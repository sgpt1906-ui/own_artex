"""Deterministic evidence-linked static assessment, never a malware verdict.

Only facts from the trusted base consumer's hash-verified report are promoted.
Submitted strings never become instructions. Fixed finding identities allow a
crash during assessment to resume without duplicating assertions. No parser,
network request or submitted program is executed by this module.
"""
import hashlib
import json
import uuid

MAX_REPORT = 2 * 1024**2
POLICY = 'bounded-static-assessment-v1'


def identity(plan_id, label):
    raw = hashlib.sha256((plan_id + ':' + POLICY + ':' + label).encode()).digest()[:16]
    return str(uuid.UUID(bytes=raw, version=4))


def assessment(controller, plan):
    store = controller.evidence
    sid = plan['session_id']
    with store.lock:
        row = store.db.execute(
            "SELECT body FROM events WHERE session=? AND kind='report' ORDER BY seq LIMIT 1",
            (sid,),
        ).fetchone()
        if not row:
            raise ValueError('base report missing; assessment not inferred')
        blob_id = json.loads(row[0])['evidence']['blob_id']
        metadata, path = store.blob(sid, blob_id)
        if metadata['kind'] != 'report' or metadata['length'] > MAX_REPORT:
            raise ValueError('bounded base report required')
        with path.open('rb') as source:
            raw = source.read(MAX_REPORT + 1)
        if len(raw) != metadata['length'] or hashlib.sha256(raw).hexdigest() != metadata['sha256']:
            raise ValueError('base report integrity mismatch')
        report = json.loads(raw)
        sample, _ = controller.samples.item(plan['sample_id'])
        if (report.get('tool') != 'artex-bounded-triage'
                or report.get('sha256') != sample['sha256']
                or report.get('length') != sample['length']
                or report.get('scope', {}).get('sample_execution') is not False):
            raise ValueError('static report provenance mismatch')

    def put(label, category, certainty, title, detail):
        return controller.findings.put(sid, identity(plan['plan_id'], label), {
            'category': category, 'certainty': certainty,
            'title': title, 'detail': detail,
            'blob_ids': [blob_id], 'operation_ids': [],
        })

    content = report.get('content', {})
    kind = content.get('header_kind')
    # Deliberately never interpolate arbitrary report strings into instructions
    # or titles. All dynamic output below is bounded fixed-shape numeric data.
    accepted_kind = kind if kind in ('PE_candidate', 'ELF', 'DEX', 'other') else 'unclassified'
    results = [put('identity', 'static_indicator', 'observed',
                   'Hash-bound static triage available',
                   'The base consumer returned metadata for the imported sample. '
                   'Header classification: ' + accepted_kind + '. '
                   'This is parser output, not evidence of runtime behavior.')]
    pe = content.get('pe_details', {})
    sections = pe.get('sections', []) if isinstance(pe, dict) else []
    if isinstance(sections, list):
        writable_executable = sum(1 for section in sections[:96]
                                  if isinstance(section, dict)
                                  and section.get('writable') is True
                                  and section.get('executable') is True)
        if writable_executable:
            results.append(put('pe-wx', 'static_indicator', 'observed',
                               'PE declares writable executable sections',
                               'The bounded PE parser reports ' + str(writable_executable)
                               + ' sections with both flags. These flags alone do not establish maliciousness '
                               'or prove the sections were mapped or executed.'))
    archive = content.get('zip', {})
    if isinstance(archive, dict) and archive.get('traversal_names_present') is True:
        results.append(put('archive-paths', 'static_indicator', 'observed',
                           'Archive contains traversal-like names',
                           'The archive directory contains absolute or parent-traversal names. '
                           'No archive files were extracted. This does not establish an exploitable extraction path.'))
    indicators = content.get('literal_indicators', {})
    if isinstance(indicators, dict):
        urls = indicators.get('literal_urls', [])
        if isinstance(urls, list) and urls:
            results.append(put('literal-urls', 'static_indicator', 'observed',
                               'Literal URL candidates found in bounded bytes',
                               'The static scan returned URL-like strings. Consult the linked base report for values. '
                               'No URL was contacted, and strings do not prove a network connection or ownership.'))
    apk = content.get('apk')
    if isinstance(apk, dict):
        results.append(put('apk-scope', 'limitation', 'unverified',
                           'APK metadata is not an Android behavior observation',
                           'APK decoding is bounded and may omit unsupported manifest, DEX, native or packed content. '
                           'No installation, application launch, granted-permission check or runtime network observation '
                           'is established by this static plan.'))
    results.append(put('scope', 'limitation', 'unverified',
                       'Static assessment has incomplete analysis scope',
                       'This deterministic assessment is not a model investigation or malware verdict. '
                       'Parsing is bounded; absence of an indicator is not evidence of absence. '
                       'Signature trust, unpacking, full decompilation, dynamic behavior and remote durability '
                       'are not established. Supplemental parser outcomes and failures remain separate evidence.'))
    return {'policy': POLICY, 'source_blob': blob_id,
            'finding_ids': [result['finding_id'] for result in results],
            'sample_execution': False, 'malware_verdict': 'not_issued'}
