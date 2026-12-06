#!/usr/bin/env python3
"""Gated offline Windows guest launch primitive, NOT a ready analysis profile.

No media is downloaded/distributed. Requires owner-reviewed media manifest and
KVM; no native/TCG fallback. It exposes only private local QMP/VNC UNIX sockets.
Guest network is absent. Guest tooling, installation and boundary validation are
separate unfinished gates; this launcher is never called by the live controller.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from preflight import probe


def media(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_mode&0o077: raise ValueError('private reviewed manifest required')
    value=json.loads(path.read_text())
    if set(value)!={'version','base_image','sha256','format','rights_review','approved_for_local_virtualization'}:
        raise ValueError('invalid media manifest')
    if value['version']!=1 or value['approved_for_local_virtualization'] is not True or not isinstance(value['rights_review'],str) or not value['rights_review'].strip():
        raise ValueError('owner rights review required')
    if value['format'] not in ('qcow2','raw'): raise ValueError('unsupported base format')
    image=Path(value['base_image'])
    if not image.is_absolute() or image.is_symlink() or not image.is_file(): raise ValueError('private local base image required')
    digest=hashlib.sha256()
    with image.open('rb') as source:
        for chunk in iter(lambda:source.read(1024**2),b''): digest.update(chunk)
    if digest.hexdigest()!=value['sha256']: raise ValueError('media integrity mismatch')
    return value


def launch(manifest,directory,memory_mib=6144):
    if os.getuid()==0: raise ValueError('unprivileged guest supervisor required')
    directory=Path(directory)
    if not directory.is_absolute() or directory.exists() or any(p.is_symlink() for p in directory.parents):
        raise ValueError('fresh private guest directory required')
    if not 4096<=memory_mib<=8192: raise ValueError('guest memory policy')
    resources=probe(directory.parent)
    if not resources['kvm_create_vm']: raise ValueError('KVM unavailable; no fallback')
    if resources['memory_available_bytes']<(memory_mib+3072)*1024**2: raise ValueError('insufficient host memory reserve')
    if resources['disk_free_bytes']<20*1024**3: raise ValueError('insufficient host disk reserve')
    value=media(manifest)
    for program in ('qemu-img','qemu-system-x86_64'):
        if not shutil.which(program): raise ValueError('reviewed QEMU installation required')
    directory.mkdir(mode=0o700)
    overlay=directory/'session.qcow2'
    result=subprocess.run(['qemu-img','create','-q','-f','qcow2','-F',value['format'],'-b',value['base_image'],str(overlay)],
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
    if result.returncode: raise ValueError('overlay creation failed')
    args=['qemu-system-x86_64','-enable-kvm','-machine','q35,accel=kvm','-cpu','host','-smp','2','-m',str(memory_mib),
          '-nodefaults','-no-user-config','-nic','none','-display','none','-vga','std',
          '-drive','file='+str(overlay)+',if=ide,format=qcow2',
          '-qmp','unix:'+str(directory/'qmp.sock')+',server=on,wait=off',
          '-vnc','unix:'+str(directory/'vnc.sock'),
          '-monitor','none','-serial','file:'+str(directory/'serial.log'),
          '-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny']
    # Do not inherit controller, CI or storage credential environment.
    env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':str(directory),'LANG':'C.UTF-8'}
    with (directory/'qemu.private.log').open('xb') as log:
        process=subprocess.Popen(args,env=env,stdout=log,stderr=log)
        try: return process.wait()
        finally:
            if process.poll() is None: process.terminate(); process.wait(timeout=20)


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--reviewed-media-manifest',required=True)
    parser.add_argument('--guest-dir',required=True); parser.add_argument('--memory-mib',type=int,default=6144)
    args=parser.parse_args(); os.umask(0o077)
    raise SystemExit(launch(args.reviewed_media_manifest,args.guest_dir,args.memory_mib))

if __name__=='__main__':
    try: main()
    except Exception: raise SystemExit('Offline Windows guest launch rejected; no native fallback performed') from None
