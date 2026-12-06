"""Read-only capability/readiness explanation. Never activates a capability.

A fresh trusted-host lease is operational metadata, not a working parser,
allocation, guest, containment or public-ingress attestation. Fixed limitations
cannot be cleared by caller/worker input or by an LLM-authored finding.
"""
import time


def snapshot(controller,services):
    def lease(name):
        value=services.get(name,{})
        return value.get('host_service_active') is True
    base=lease('static-base');toolbox=lease('static-toolbox');remote=lease('static-allocator');fixture=lease('allocator')
    admitted=sorted(getattr(getattr(controller,'dynamic',None),'enabled_profiles',()))
    return {
        'schema_version':1,'observed_at':int(time.time()),
        'source':'controller configuration and ephemeral host-service leases',
        'full_project_ready':False,'submitted_file_execution_available':bool(admitted) and lease('dynamic-allocator'),
        'operator_activation_available_from_caller':False,'submitted_execution_admitted_profiles':admitted,
        'admission_is_runtime_verification':False,
        'paths':[
            {'id':'quarantine','scope':'authorized file storage and hash identity only','state':'controller_configured',
             'execution':False,'notes':'An import acknowledgement does not mean static analysis or remote durability.'},
            {'id':'static-base','scope':'bounded non-executing metadata triage','state':'host_lease_fresh' if base else 'host_lease_not_observed',
             'execution':False,'notes':'A fresh lease does not verify container/image/parser readiness; inspect the session report.'},
            {'id':'static-toolbox','scope':'fixed non-executing supplemental parsers','state':'host_lease_fresh' if toolbox or remote else 'host_lease_not_observed',
             'execution':False,'notes':'Tool installation and dispatch success are not implied. Per-job provenance and outcomes remain authoritative.'},
            {'id':'plans','scope':'deterministic static, repository-fixture or explicitly admitted submitted-file coordination','state':'configured' if controller.plan_engine_enabled else 'disabled',
             'execution':False,'notes':'A finished plan is not a complete malware-analysis verdict. Ambiguous actions are not replayed.'},
            {'id':'android-fixture','scope':'repository-owned harmless fixture only; no submitted sample','state':'allocator_lease_fresh' if fixture else 'allocator_lease_not_observed',
             'execution':False,'notes':'Worker allocation, emulator readiness, fixture outcome and cleanup are separate observations.'},
            {'id':'android-submitted','scope':'submitted APK dynamic analysis','state':'admitted_unverified' if any(profile in admitted for profile in ('android-offline','android-network')) else 'disabled_unverified','execution':False,
             'notes':'Submitted-APK requests use the selected offline or network-enabled profile and require trusted policy, live allocation and per-run evidence. Admission is not readiness or containment proof.'},
            {'id':'windows-submitted','scope':'submitted EXE dynamic analysis (owner prefers disposable Windows runner)','state':'admitted_unverified' if 'windows-host' in admitted else 'disabled_unverified','execution':False,
             'notes':'Explicit direct Windows-host mode uses a filtered ordinary-user process, not a VM or sandbox. Same-account host tampering remains possible. Admission is not proof of successful worker provisioning or scoped access.'},
            {'id':'private-serve','scope':'password-protected private Serve (HTTPS or explicit tailnet HTTP)','state':'not_observed_by_controller','execution':False,
             'notes':'Connect your device to the tailnet. Explicit serve-http uses encrypted overlay transport but is not browser HTTPS. Authentication and narrow ACLs remain required.'},
            {'id':'public-funnel','scope':'optional public HTTPS UI, no longer required','state':'optional_not_observed','execution':False,
             'notes':'This controller cannot attest public DNS/TLS or authentication. No private Serve or TLS-bypass fallback.'},
        ],
        'blockers':[
            {'id':'submitted-execution','owner':'reviewed guest runtime integration','caller_fixable':False,
             'detail':'Submitted profiles need explicit trusted admission and per-run proof. Direct Windows host execution must never be described as a contained guest.'},
            {'id':'windows-worker','owner':'trusted operator and execution-boundary review','caller_fixable':False,
             'detail':'Submitted-EXE control/evidence authority, ordinary-user policy and tamper/cleanup boundaries are not proven. An owned runner fixture does not establish a general worker.'},
                        {'id':'allocation-boundary','owner':'trusted operator','caller_fixable':False,
             'detail':'Select strict independently reviewed identities/ACLs or explicit disposable-performance shared-tag policy; neither a lease nor admission proves an actual execution.'},
        ],
        'durability':controller.evidence.durability(),
        'scope':'explanation only; no permission grant, readiness promotion, cleanup or containment attestation',
    }
