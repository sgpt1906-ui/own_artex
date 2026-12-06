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
    return {
        'schema_version':1,'observed_at':int(time.time()),
        'source':'controller configuration and ephemeral host-service leases',
        'full_project_ready':False,'submitted_file_execution_available':False,
        'operator_activation_available_from_caller':False,
        'paths':[
            {'id':'quarantine','scope':'authorized file storage and hash identity only','state':'controller_configured',
             'execution':False,'notes':'An import acknowledgement does not mean static analysis or remote durability.'},
            {'id':'static-base','scope':'bounded non-executing metadata triage','state':'host_lease_fresh' if base else 'host_lease_not_observed',
             'execution':False,'notes':'A fresh lease does not verify container/image/parser readiness; inspect the session report.'},
            {'id':'static-toolbox','scope':'fixed non-executing supplemental parsers','state':'host_lease_fresh' if toolbox or remote else 'host_lease_not_observed',
             'execution':False,'notes':'Tool installation and dispatch success are not implied. Per-job provenance and outcomes remain authoritative.'},
            {'id':'plans','scope':'deterministic static or repository-fixture coordination','state':'configured' if controller.plan_engine_enabled else 'disabled',
             'execution':False,'notes':'A finished plan is not a complete malware-analysis verdict. Ambiguous actions are not replayed.'},
            {'id':'android-fixture','scope':'repository-owned harmless fixture only; no submitted sample','state':'allocator_lease_fresh' if fixture else 'allocator_lease_not_observed',
             'execution':False,'notes':'Worker allocation, emulator readiness, fixture outcome and cleanup are separate observations.'},
            {'id':'android-submitted','scope':'submitted APK dynamic analysis','state':'disabled_unverified','execution':False,
             'notes':'Dormant isolated-runtime source is not a registered submitted-file execution capability.'},
            {'id':'windows-submitted','scope':'ordinary-user isolated Windows guest analysis','state':'disabled_unverified','execution':False,
             'notes':'Requires licensed guest media and demonstrated isolation, ordinary-user automation and evidence/cleanup boundaries.'},
            {'id':'public-funnel','scope':'password-protected public HTTPS UI','state':'not_observed_by_controller','execution':False,
             'notes':'This controller cannot attest public DNS/TLS or authentication. No private Serve or TLS-bypass fallback.'},
        ],
        'blockers':[
            {'id':'submitted-execution','owner':'reviewed guest runtime integration','caller_fixable':False,
             'detail':'No submitted EXE/APK execution profile is registered. Never substitute a hosted-runner host for a contained guest.'},
            {'id':'windows-guest','owner':'trusted operator and guest-runtime review','caller_fixable':False,
             'detail':'Licensed media, ordinary-user desktop, tamper boundaries and real guest evidence remain required.'},
            {'id':'public-tls','owner':'tailnet/certificate service and trusted operator','caller_fixable':False,
             'detail':'Public TLS readiness must be observed independently; a local certificate request is not readiness.'},
            {'id':'allocation-boundary','owner':'trusted operator','caller_fixable':False,
             'detail':'Narrow identities/ACLs and end-to-end private worker allocation require separate reviewed proof.'},
        ],
        'durability':controller.evidence.durability(),
        'scope':'explanation only; no permission grant, readiness promotion, cleanup or containment attestation',
    }
