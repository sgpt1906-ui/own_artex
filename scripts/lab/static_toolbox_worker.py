#!/usr/bin/env python3
"""Fixed-entrypoint optional static toolbox. BUILD ONLY / UNVERIFIED.

Run only in the no-network read-only restricted container. All returned data is
untrusted. No executable sample, caller-selected command/path or trust verdict.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

TOOLS=frozenset(('pefile','lief','yara','disassemble'))
PAYLOAD='/input/payload'


def pefile_report():
    import pefile
    image=pefile.PE(PAYLOAD,fast_load=True)
    try:
        image.parse_data_directories(directories=[1,0,14])
        imports=[]
        for entry in getattr(image,'DIRECTORY_ENTRY_IMPORT',[])[:64]:
            imports.append({'dll':entry.dll.decode(errors='replace')[:256],
                'symbols':[{'name':item.name.decode(errors='replace')[:256] if item.name else None,'ordinal':item.ordinal}
                           for item in entry.imports[:128]]})
        exports=[{'name':entry.name.decode(errors='replace')[:256] if entry.name else None,'ordinal':entry.ordinal,'rva':entry.address}
                 for entry in getattr(getattr(image,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[])[:128]]
        return {'imports':imports,'exports':exports,'entrypoint_rva':image.OPTIONAL_HEADER.AddressOfEntryPoint,
            'image_base':image.OPTIONAL_HEADER.ImageBase,'machine':image.FILE_HEADER.Machine,'signature_verification':'not_performed',
            'truncation_policy':{'dlls':64,'symbols_per_dll':128,'exports':128}}
    finally:image.close()


def lief_report():
    import lief
    binary=lief.parse(PAYLOAD)
    if binary is None:raise ValueError('unsupported LIEF input')
    libraries=[];sections=[];imports=[]
    for index,section in enumerate(binary.sections):
        if index>=96:break
        sections.append({'name':str(section.name)[:128],'size':int(section.size),'offset':int(section.offset)})
    for index,item in enumerate(getattr(binary,'imported_functions',[])):
        if index>=256:break
        imports.append(str(getattr(item,'name',''))[:256])
    for index,item in enumerate(getattr(binary,'libraries',[])):
        if index>=64:break
        libraries.append(str(item)[:256])
    return {'format':str(binary.format),'entrypoint':int(binary.entrypoint),'sections':sections,
            'libraries':libraries,'imported_functions':imports,'signature_verification':'not_performed','complete_program_analysis':False}


def yara_report():
    import yara
    rules=Path('/opt/toolbox/triage.yar').read_text()
    compiled=yara.compile(source=rules,includes=False)
    matches=compiled.match(PAYLOAD,timeout=15)
    return {'ruleset_sha256':hashlib.sha256(rules.encode()).hexdigest(),
            'matches':[{'rule':match.rule,'tags':list(match.tags)[:16]} for match in matches[:128]],
            'meaning':'structural/literal indicators only; not a malware verdict'}


def disassemble_report():
    import capstone
    import pefile
    image=pefile.PE(PAYLOAD,fast_load=True)
    try:
        machine=image.FILE_HEADER.Machine
        if machine not in (0x14c,0x8664):raise ValueError('entrypoint disassembly supports x86/x64 PE only')
        rva=image.OPTIONAL_HEADER.AddressOfEntryPoint
        raw=image.get_data(rva,512)
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64 if machine==0x8664 else capstone.CS_MODE_32)
        rows=[]
        for instruction in decoder.disasm(raw,image.OPTIONAL_HEADER.ImageBase+rva):
            rows.append({'address':instruction.address,'bytes':instruction.bytes.hex(),'mnemonic':instruction.mnemonic,'operands':instruction.op_str})
            if len(rows)>=128:break
        return {'instructions':rows,'entrypoint_rva':rva,'bytes_considered':len(raw),'scope':'linear bounded entrypoint decode, not CFG/decompilation or execution'}
    finally:image.close()


def main():
    if len(sys.argv)!=2 or sys.argv[1] not in TOOLS:raise ValueError('fixed reviewed static tool required')
    path=Path(PAYLOAD)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>512*1024**2:raise ValueError('bounded payload required')
    tool=sys.argv[1];digest=hashlib.sha256()
    with path.open('rb') as source:
        for raw in iter(lambda:source.read(1024**2),b''):digest.update(raw)
    from importlib.metadata import version
    packages={'pefile':'pefile','lief':'lief','yara':'yara-python','disassemble':'capstone'}
    function={'pefile':pefile_report,'lief':lief_report,'yara':yara_report,'disassemble':disassemble_report}[tool]
    value={'schema_version':1,'tool':tool,'tool_version':version(packages[tool]),'sha256':digest.hexdigest(),
        'length':path.stat().st_size,'result':function(),'scope':{'sample_execution':False,'full_analysis_complete':False,'untrusted':True}}
    raw=json.dumps(value,sort_keys=True,allow_nan=False)
    if len(raw.encode())>2*1024**2:raise ValueError('bounded static toolbox output')
    print(raw)

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Reviewed static toolbox operation unavailable; no sample executed') from None
