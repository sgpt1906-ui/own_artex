#!/usr/bin/env python3
"""Bounded metadata parsers. BUILD ONLY / UNVERIFIED, no sample execution.

All decoded names/strings are untrusted evidence. No path extraction, network,
subprocesses, signature-trust claims, whole-program decompilation or unpacking.
"""
from collections import Counter
import io
import math
import re
import struct
import zipfile

MAX_READ=8*1024**2

class Unsupported(ValueError):pass


def unpack(fmt,data,offset=0):
    length=struct.calcsize(fmt)
    if type(offset) is not int or offset<0 or offset+length>len(data):raise Unsupported('bounded structure unavailable')
    return struct.unpack_from(fmt,data,offset)


def cstring(data,offset,maximum=256):
    if not 0<=offset<len(data):raise Unsupported('string offset outside bounded input')
    end=data.find(b'\0',offset,min(len(data),offset+maximum+1))
    if end<0:raise Unsupported('unterminated bounded string')
    return data[offset:end].decode('utf-8',errors='replace')


def entropy(raw):
    if not raw:return 0.0
    counts=Counter(raw);total=len(raw)
    return round(-sum((count/total)*math.log2(count/total) for count in counts.values()),4)


def pe_details(source,size):
    source.seek(0);data=source.read(min(size,MAX_READ))
    if data[:2]!=b'MZ':raise Unsupported('not a PE candidate')
    (pe,)=unpack('<I',data,0x3c)
    if pe>4*1024**2 or data[pe:pe+4]!=b'PE\0\0':raise Unsupported('PE header outside parser budget')
    machine,count,_,_,_,opt_size,_=unpack('<HHIIIHH',data,pe+4)
    if count>96 or opt_size>4096:raise Unsupported('PE table budget')
    optional=pe+24;(magic,)=unpack('<H',data,optional)
    if magic not in (0x10b,0x20b):raise Unsupported('PE optional format')
    is64=magic==0x20b;directory=optional+(112 if is64 else 96)
    (directories,)=unpack('<I',data,directory-4)
    if directory>optional+opt_size:raise Unsupported('truncated PE optional header')
    sections=[]
    for index in range(count):
        offset=optional+opt_size+index*40
        name,virtual_size,virtual_address,raw_size,raw_offset,_,_,_,_,flags=unpack('<8sIIIIIIHHI',data,offset)
        if raw_offset+raw_size>size:raise Unsupported('PE section outside file')
        source.seek(raw_offset);sample=source.read(min(raw_size,65536))
        sections.append({'name':name.split(b'\0')[0].decode('ascii',errors='replace'),
            'virtual_address':virtual_address,'virtual_size':virtual_size,'raw_offset':raw_offset,'raw_size':raw_size,
            'readable':bool(flags&0x40000000),'writable':bool(flags&0x80000000),'executable':bool(flags&0x20000000),
            'entropy_sample_bytes':len(sample),'sample_entropy':entropy(sample)})
    def rva(address,length=1):
        if type(address) is not int or address<0 or length<0:raise Unsupported('invalid RVA')
        for section in sections:
            relative=address-section['virtual_address']
            if 0<=relative and relative+length<=section['raw_size']:
                offset=section['raw_offset']+relative
                if offset+length<=len(data):return offset
        # A directory may point into headers, but never past the section table.
        header_end=optional+opt_size+count*40
        if address+length<=min(header_end,len(data)):return address
        raise Unsupported('RVA outside bounded raw data')
    def entry(index):
        if index>=directories or directory+(index+1)*8>optional+opt_size:return (0,0)
        return unpack('<II',data,directory+index*8)
    imports=[];imports_truncated=False;function_count=0
    import_rva,import_size=entry(1)
    if import_rva and import_size:
        try:
            table=rva(import_rva,20)
            for index in range(min(64,import_size//20)):
                original,_,_,name_address,first=unpack('<IIIII',data,rva(import_rva+index*20,20))
                if not any((original,name_address,first)):break
                name=cstring(data,rva(name_address))
                thunk=original or first;functions=[]
                for position in range(128):
                    width=8 if is64 else 4
                    (value,)=unpack('<Q' if is64 else '<I',data,rva(thunk+position*width,width))
                    if value==0:break
                    if value&(1<<(width*8-1)):functions.append({'ordinal':value&65535})
                    else:functions.append({'name':cstring(data,rva(value+2))})
                    function_count+=1
                    if function_count>=512:imports_truncated=True;break
                else:imports_truncated=True
                imports.append({'dll':name,'functions':functions})
                if imports_truncated:break
            if len(imports)>=64:imports_truncated=True
        except Unsupported:imports_truncated=True
    exports=[];exports_truncated=False
    export_rva,export_size=entry(0)
    if export_rva and export_size:
        try:
            offset=rva(export_rva,40)
            _,_,_,_,_,base,total,name_count,_,names_rva,ordinals_rva=unpack('<IIHHIIIIIII',data,offset)
            for index in range(min(name_count,128)):
                (address,)=unpack('<I',data,rva(names_rva+index*4,4))
                (ordinal,)=unpack('<H',data,rva(ordinals_rva+index*2,2))
                if ordinal>=total:raise Unsupported('PE export ordinal outside declared function table')
                exports.append({'name':cstring(data,rva(address)),'ordinal':base+ordinal})
            exports_truncated=name_count>128
        except Unsupported:exports_truncated=True
    entrypoint,=unpack('<I',data,optional+16)
    subsystem,dll_flags=unpack('<HH',data,optional+68)
    certificate_offset,certificate_size=entry(4)
    return {'status':'bounded_metadata','sections':sections,'imports':imports,'imports_truncated':imports_truncated,
        'exports':exports,'exports_truncated':exports_truncated,'entrypoint_rva':entrypoint,'subsystem':subsystem,
        'declares_aslr':bool(dll_flags&0x40),'declares_dep':bool(dll_flags&0x100),'declares_high_entropy_va':bool(dll_flags&0x20),
        'certificate_directory_present':bool(certificate_offset and certificate_size),'signature_verification':'not_performed',
        'parser_read_limit':len(data),'untrusted':True}


def variable_length(data,offset,utf8):
    if utf8:
        value=data[offset];offset+=1
        if value&0x80:value=((value&0x7f)<<8)|data[offset];offset+=1
    else:
        value,=unpack('<H',data,offset);offset+=2
        if value&0x8000:
            tail,=unpack('<H',data,offset);offset+=2;value=((value&0x7fff)<<16)|tail
    return value,offset


def android_strings(data,start,header,size):
    if header<28:raise Unsupported('Android string pool header')
    count,styles,flags,strings_start,styles_start=unpack('<IIIII',data,start+8)
    if count>20000 or styles>20000 or header+(count+styles)*4>size or not header+(count+styles)*4<=strings_start<=size:raise Unsupported('Android string pool budget')
    if styles_start and not strings_start<=styles_start<=size:raise Unsupported('Android string/style section boundary')
    strings_end=start+(styles_start or size)
    utf8=bool(flags&0x100);strings=[];decoded_bytes=0
    for index in range(count):
        relative,=unpack('<I',data,start+header+index*4);offset=start+strings_start+relative
        if not start+strings_start<=offset<strings_end:raise Unsupported('Android string offset')
        length,offset=variable_length(data,offset,utf8)
        if utf8:length,offset=variable_length(data,offset,True)
        length=length if utf8 else length*2
        decoded_bytes+=length
        terminator=b'\0' if utf8 else b'\0\0'
        if length>8192 or decoded_bytes>4*1024**2 or offset+length+len(terminator)>strings_end or data[offset+length:offset+length+len(terminator)]!=terminator:raise Unsupported('Android decoded string budget/termination')
        strings.append(data[offset:offset+length].decode('utf-8' if utf8 else 'utf-16le',errors='replace'))
    return strings


def android_manifest(data):
    if len(data)>2*1024**2:raise Unsupported('Android manifest budget')
    kind,header,size=unpack('<HHI',data)
    if kind!=3 or header<8 or header>size or size>len(data):raise Unsupported('binary Android XML required')
    offset=header;strings=[];nodes=[];stack=[];truncated=False;attribute_bytes=0
    android_namespace='http://schemas.android.com/apk/res/android'
    def text(index):
        if index==0xffffffff:return None
        if index>=len(strings):raise Unsupported('Android XML string index')
        return strings[index][:2048]
    while offset+8<=size:
        kind,chunk_header,chunk_size=unpack('<HHI',data,offset)
        if chunk_size<chunk_header or chunk_header<8 or chunk_size<8 or offset+chunk_size>size:raise Unsupported('Android XML chunk boundary')
        if kind==1:strings=android_strings(data,offset,chunk_header,chunk_size)
        elif kind==0x102:
            if chunk_header<16 or chunk_size<36:raise Unsupported('Android XML element header')
            namespace_index,name_index,attr_start,attr_size,attr_count,_,_,_=unpack('<IIHHHHHH',data,offset+16)
            element=text(name_index);element_namespace=text(namespace_index)
            if not stack and (nodes or element!='manifest' or element_namespace is not None):raise Unsupported('Android manifest root structure')
            if attr_start<20 or attr_size<20 or attr_count>64 or offset+16+attr_start+attr_size*attr_count>offset+chunk_size:raise Unsupported('Android XML attribute budget')
            attributes={};seen_attributes=set()
            for index in range(attr_count):
                begin=offset+16+attr_start+index*attr_size
                if begin+20>offset+chunk_size:raise Unsupported('Android XML attribute bounds')
                namespace,key,raw,value_size,_,value_type,value=unpack('<IIIHBBI',data,begin)
                if value_size<8:raise Unsupported('Android XML typed attribute')
                if raw!=0xffffffff:decoded=text(raw)
                elif value_type==3:decoded=text(value)
                elif value_type==0x12:decoded=bool(value)
                elif value_type in (0x10,0x11):decoded=value
                else:decoded={'typed_value':value,'type':value_type}
                key_name=text(key) or '?';namespace_name=text(namespace)
                qualified=(namespace_name,key_name)
                if qualified in seen_attributes:raise Unsupported('duplicate Android XML attribute')
                seen_attributes.add(qualified)
                attribute_bytes+=len(key_name.encode())+len(str(decoded).encode())+len((namespace_name or '').encode())
                if attribute_bytes>256*1024:truncated=True;break
                if namespace_name==android_namespace or (namespace_name is None and element=='manifest' and key_name=='package'):
                    if key_name in attributes:raise Unsupported('ambiguous Android framework attribute')
                    attributes[key_name]=decoded
            nodes.append({'element':element,'namespace':element_namespace,'parent':stack[-1] if stack else None,'depth':len(stack),'attributes':attributes})
            stack.append((element,element_namespace))
            if truncated or len(stack)>128 or len(nodes)>=512:truncated=True;break
        elif kind==0x103:
            if chunk_header<16 or chunk_size<24:raise Unsupported('Android XML closing element header')
            namespace_index,name_index=unpack('<II',data,offset+16)
            if not stack or stack.pop()!=(text(name_index),text(namespace_index)):raise Unsupported('Android XML element nesting mismatch')
        offset+=chunk_size
    if not truncated and (offset!=size or stack):raise Unsupported('incomplete Android XML document')
    permissions=[];components=[];package=None;sdk={};application={}
    for node in nodes:
        if node['namespace'] is not None:continue
        name=node['element'];attrs=node['attributes'];parent_node=node['parent']
        parent=parent_node[0] if parent_node and parent_node[1] is None else '__custom_namespace__' if parent_node else None
        if name=='manifest' and parent is None:package=attrs.get('package')
        elif name in ('uses-permission','uses-permission-sdk-23') and parent=='manifest':
            permissions.append({'name':attrs.get('name'),'max_sdk':attrs.get('maxSdkVersion')})
        elif name=='uses-sdk' and parent=='manifest':sdk={key:attrs.get(key) for key in ('minSdkVersion','targetSdkVersion','maxSdkVersion')}
        elif name=='application' and parent=='manifest':application={key:attrs.get(key) for key in ('name','debuggable','allowBackup','usesCleartextTraffic','networkSecurityConfig')}
        elif name in ('activity','activity-alias','service','receiver','provider') and parent=='application':
            components.append({'kind':name,**{key:attrs.get(key) for key in ('name','exported','permission','enabled','authorities')}})
    return {'status':'bounded_binary_xml','package':package,'permissions':permissions[:256],'sdk':sdk,
        'application':application,'components':components[:256],'elements_decoded':len(nodes),'truncated':truncated,
        'attribute_namespace_policy':'Android framework URI, except unqualified root package; custom namespaces not interpreted',
        'exported_default_semantics':'not_inferred','untrusted':True}


def dex_metadata(data):
    if len(data)<112 or data[:4]!=b'dex\n' or data[7]!=0:raise Unsupported('standard DEX header required')
    size,header,endian=unpack('<III',data,32)
    if size<112 or header!=112 or endian!=0x12345678:raise Unsupported('DEX endian or header version')
    string_count,string_offset,type_count,type_offset,proto_count,proto_offset,field_count,field_offset,method_count,method_offset,class_count,class_offset=unpack('<12I',data,56)
    if string_count>1000000 or type_count>1000000 or class_count>1000000:raise Unsupported('DEX index budget')
    input_length=len(data);data=data[:size]
    for count,offset,width in ((string_count,string_offset,4),(type_count,type_offset,4),(proto_count,proto_offset,12),(field_count,field_offset,8),(method_count,method_offset,8),(class_count,class_offset,32)):
        if count and (offset<112 or offset%4 or offset+count*width>size):raise Unsupported('DEX declared table boundary')
    def uleb(offset):
        result=0
        for shift in range(0,35,7):
            if offset>=len(data):raise Unsupported('DEX variable integer boundary')
            value=data[offset];offset+=1;result|=(value&127)<<shift
            if not value&128:return result,offset
        raise Unsupported('DEX variable integer length')
    def dex_string(index):
        if index>=string_count:raise Unsupported('DEX string index')
        address,=unpack('<I',data,string_offset+index*4)
        _,address=uleb(address)
        return cstring(data,address,1024)
    classes=[];truncated=class_count>128
    for index in range(min(class_count,128)):
        try:
            type_index,flags,superclass=unpack('<III',data,class_offset+index*32)
            if type_index>=type_count:raise Unsupported('DEX type index')
            name_index,=unpack('<I',data,type_offset+type_index*4)
            classes.append({'descriptor':dex_string(name_index),'access_flags':flags})
        except Unsupported:truncated=True;break
    return {'status':'bounded_dex_metadata','declared_file_size':size,'version':data[4:7].decode('ascii',errors='replace'),
        'input_bytes':input_length,'input_truncated':input_length<size,'declared_size_matches_input':input_length==size,
        'string_count':string_count,'type_count':type_count,'method_count':method_count,'field_count':field_count,
        'class_count':class_count,'classes':classes,'classes_truncated':truncated,'bytecode_decompiled':False,'untrusted':True}


def apk_details(source,size):
    result={'manifest':{'status':'not_read'},'dex':[],'untrusted':True,'archive_extracted':False}
    # Caller has already applied central-directory and entry-count admission.
    source.seek(0)
    with zipfile.ZipFile(source) as archive:
        entries=archive.infolist()
        if len(entries)>20000:raise Unsupported('APK central directory budget')
        candidates=[entry for entry in entries if entry.filename=='AndroidManifest.xml' or re.fullmatch(r'classes(?:[0-9]+)?\.dex',entry.filename)]
        candidates.sort(key=lambda entry:(entry.filename!='AndroidManifest.xml',entry.filename))
        name_counts=Counter(entry.filename for entry in candidates)
        result['ambiguous_duplicate_entries']=sorted(name for name,count in name_counts.items() if count>1)[:64]
        total=0
        for entry in candidates[:4]:
            if name_counts[entry.filename]>1:
                if entry.filename=='AndroidManifest.xml':result['manifest']={'status':'ambiguous_duplicate_entry_not_decoded'}
                else:result['dex'].append({'entry':entry.filename,'metadata':{'status':'ambiguous_duplicate_entry_not_decoded'}})
                continue
            if entry.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) or entry.flag_bits&1 or entry.file_size>4*1024**2 or entry.compress_size==0 or entry.file_size>max(1,entry.compress_size)*100:
                result['manifest' if entry.filename=='AndroidManifest.xml' else 'dex_skipped']={'status':'entry_budget_or_encryption'}
                continue
            if total+entry.file_size>MAX_READ:break
            with archive.open(entry) as stream:data=stream.read(min(4*1024**2+1,entry.file_size+1))
            total+=len(data)
            if len(data)!=entry.file_size:raise Unsupported('APK decompression byte budget')
            try:
                value=android_manifest(data) if entry.filename=='AndroidManifest.xml' else dex_metadata(data)
            except (Unsupported,IndexError,UnicodeError,struct.error):value={'status':'malformed_or_unsupported'}
            if entry.filename=='AndroidManifest.xml':result['manifest']=value
            else:result['dex'].append({'entry':entry.filename,'metadata':value})
        result['entries_considered']=len(candidates[:4]);result['entries_omitted']=max(0,len(candidates)-4)
        result['decompressed_bytes_inspected']=total
    return result


def elf_details(data):
    if len(data)<64 or data[:4]!=b'\x7fELF':raise Unsupported('ELF header required')
    word,endian=data[4],data[5]
    if word not in (1,2) or endian not in (1,2):raise Unsupported('ELF encoding')
    order='<' if endian==1 else '>'
    kind,machine,version=unpack(order+'HHI',data,16)
    entry,=unpack(order+('I' if word==1 else 'Q'),data,24)
    return {'status':'header_read','bits':32 if word==1 else 64,'byte_order':'little' if endian==1 else 'big',
        'file_type':kind,'machine':{3:'x86',62:'x86_64',40:'arm',183:'arm64'}.get(machine,'other'),
        'entrypoint':entry,'version':version,'dynamic_dependencies':'not_decoded','untrusted':True}


def indicators(data):
    urls=[];domains=[]
    for match in re.finditer(rb'https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{3,512}',data):
        value=match.group().decode('ascii',errors='replace')
        if value not in urls:urls.append(value)
        if len(urls)>=64:break
    for match in re.finditer(rb'(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,5}[A-Za-z]{2,24}(?![A-Za-z0-9_-])',data):
        value=match.group().decode('ascii').lower()
        if value not in domains:domains.append(value)
        if len(domains)>=64:break
    return {'literal_urls':urls,'domain_candidates':domains,'network_requests_performed':False,
            'scope':'bounded raw-byte string candidates; may contain false positives','untrusted':True}
