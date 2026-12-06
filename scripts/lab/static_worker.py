#!/usr/bin/env python3
"""Bounded static triage worker. Run only in the no-network restricted profile.

Never executes a sample, extracts archives or verifies trust/signatures. Findings
and strings are untrusted private evidence, not commands or an execution verdict.
"""
import hashlib
import json
import os
import re
import stat
import struct
import sys
import zipfile

from static_formats import pe_details,apk_details,dex_metadata,elf_details,indicators

MAX_FILE = 512*1024**2
STRING_SCAN = 2*1024**2
MAX_STRINGS = 100
MAX_DIRECTORY = 16*1024**2
MAX_ENTRIES = 20000


def pe_traits(source,size):
    result = {'status':'malformed_or_unsupported'}
    source.seek(0x3c); raw = source.read(4)
    if len(raw) != 4: return result
    offset = struct.unpack('<I',raw)[0]
    if not 64 <= offset <= min(size-24,4*1024**2): return result
    source.seek(offset); header = source.read(24)
    if len(header) != 24 or header[:4] != b'PE\0\0': return result
    machine,sections,timestamp,_,_,optional_size,flags = struct.unpack('<HHIIIHH',header[4:])
    if sections > 96 or optional_size > 4096 or offset+24+optional_size+sections*40 > size: return result
    optional = source.read(optional_size)
    magic = struct.unpack_from('<H',optional)[0] if len(optional) >= 2 else 0
    directories = 96 if magic == 0x10b else 112 if magic == 0x20b else None
    declared_clr = False
    if directories and len(optional) >= directories+15*8:
        number = struct.unpack_from('<I',optional,directories-4)[0]
        rva,length = struct.unpack_from('<II',optional,directories+14*8)
        declared_clr = number >= 15 and bool(rva and length)
    names = []
    for _ in range(sections):
        section = source.read(40)
        names.append(section[:8].split(b'\0')[0].decode('ascii',errors='replace'))
    result.update(status='header_read',machine={0x14c:'x86',0x8664:'x86_64',0xaa64:'arm64'}.get(machine,'other'),
                  pe_format={0x10b:'PE32',0x20b:'PE32+'}.get(magic,'other'),sections=names,
                  timestamp=timestamp,dll_flag=bool(flags & 0x2000),declares_clr_directory=declared_clr,
                  signature_verification='not_performed')
    return result


def zip_traits(source,size):
    source.seek(max(0,size-65557)); tail = source.read(65557)
    position = tail.rfind(b'PK\x05\x06')
    if position < 0 or len(tail)-position < 22: return None
    absolute = max(0,size-65557)+position
    if absolute >= 20:
        source.seek(absolute-20)
        if source.read(4) == b'PK\x06\x07':
            return {'status':'requires_extended_profile','reason':'zip64_locator'}
    _,disk,start_disk,disk_count,count,central_size,central_offset,comment_size = struct.unpack_from('<4s4H2IH',tail,position)
    if disk or start_disk or disk_count != count or count == 65535 or central_offset == 0xffffffff or central_size > MAX_DIRECTORY or count > MAX_ENTRIES:
        return {'status':'requires_extended_profile','reason':'directory_budget_zip64_or_multidisk'}
    if central_offset+central_size > size or position+22+comment_size > len(tail):
        return {'status':'malformed'}
    try:
        source.seek(0)
        with zipfile.ZipFile(source) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES: return {'status':'requires_extended_profile','reason':'entry_budget'}
            names = [entry.filename for entry in entries]
            is_apk = 'AndroidManifest.xml' in names
            abis = sorted({name.split('/')[1][:64] for name in names if name.startswith('lib/') and len(name.split('/')) >= 3})
            return {'status':'directory_read','entry_count':len(entries),'apk_manifest_present':is_apk,
                    'dex_entries':sum(bool(re.fullmatch(r'classes(?:[0-9]+)?\.dex',name)) for name in names),
                    'native_abis':abis[:32], 'declared_uncompressed_bytes':sum(entry.file_size for entry in entries),
                    'encrypted_entries':sum(bool(entry.flag_bits & 1) for entry in entries),
                    'traversal_names_present':any(name.startswith(('/','\\')) or '..' in name.replace('\\','/').split('/') for name in names),
                    'signature_verification':'not_performed','archive_extracted':False,
                    'manifest_permissions':'not_decoded' if is_apk else 'not_applicable'}
    except (ValueError, OSError, zipfile.BadZipFile, UnicodeError, NotImplementedError):
        return {'status':'malformed_or_unsupported'}


def analyze(path):
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE: raise ValueError('unsupported source')
        digest = hashlib.sha256()
        while True:
            chunk = source.read(1024**2)
            if not chunk: break
            digest.update(chunk)
        source.seek(0); prefix = source.read(STRING_SCAN)
        strings = []
        matches = re.finditer(rb'[\x20-\x7e]{6,}',prefix)
        for match in matches:
            if len(strings) >= MAX_STRINGS//2: break
            strings.append({'offset':match.start(),'encoding':'ascii','value':match.group()[:200].decode('ascii'),
                            'truncated':len(match.group())>200})
        ascii_count=len(strings);wide_count=0
        for match in re.finditer(rb'(?:[\x20-\x7e]\x00){6,256}',prefix):
            if wide_count>=MAX_STRINGS//2:break
            raw=match.group();strings.append({'offset':match.start(),'encoding':'utf-16le',
                'value':raw[:400].decode('utf-16le'),'truncated':len(raw)>400})
            wide_count+=1
        strings.sort(key=lambda row:row['offset'])
        content = {'header_kind':'PE_candidate' if prefix.startswith(b'MZ') else 'ELF' if prefix.startswith(b'\x7fELF') else 'DEX' if prefix.startswith(b'dex\n') else 'other'}
        if prefix.startswith(b'MZ'): content['pe'] = pe_traits(source,info.st_size)
        archive = zip_traits(source,info.st_size)
        if archive: content['zip'] = archive
        # These bounded decoders add evidence only; unsupported structures do
        # not erase the original file hash/header and basic triage observations.
        decoders=[]
        if prefix.startswith(b'MZ'):decoders.append(('pe_details',lambda:pe_details(source,info.st_size)))
        if prefix.startswith(b'\x7fELF'):decoders.append(('elf',lambda:elf_details(prefix)))
        if prefix.startswith(b'dex\n'):decoders.append(('dex',lambda:dex_metadata(prefix)))
        if archive and archive.get('status')=='directory_read' and archive.get('apk_manifest_present'):
            decoders.append(('apk',lambda:apk_details(source,info.st_size)))
        for key,decoder in decoders:
            try:content[key]=decoder()
            except (ValueError,IndexError,KeyError,OverflowError,OSError,struct.error,RuntimeError,NotImplementedError,zipfile.BadZipFile):
                content[key]={'status':'malformed_unsupported_or_parser_budget','untrusted':True}
        content['literal_indicators']=indicators(prefix)
        return {'schema_version':1,'tool':'artex-bounded-triage','tool_version':'0.3.0-unverified',
                'length':info.st_size,'sha256':digest.hexdigest(),'content':content,'strings':strings,
                'scope':{'static_only':True,'sample_execution':False,'archive_extraction':False,
                         'strings_scan_bytes':len(prefix),'strings_limit_reached':ascii_count>=MAX_STRINGS//2 or wide_count>=MAX_STRINGS//2,
                         'string_selection':'up to 50 ASCII and 50 printable UTF-16LE candidates ordered by offset',
                         'ascii_candidates_returned':ascii_count,'utf16le_candidates_returned':wide_count,
                         'full_analysis_complete':False,'strings_and_metadata_are_untrusted':True,'bounded_in_memory_archive_metadata_decoding':True,'archive_files_written':False}}


def main():
    try:
        # Fixed container mount, not an arbitrary path/URL supplied by an agent.
        if len(sys.argv) != 1: raise ValueError('no arguments accepted')
        print(json.dumps(analyze('/input/payload'),sort_keys=True))
    except Exception:
        raise SystemExit('Bounded static triage failed; no sample execution performed') from None


if __name__ == '__main__': main()
