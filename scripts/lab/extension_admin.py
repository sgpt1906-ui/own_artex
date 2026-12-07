#!/usr/bin/env python3
"""Trusted local extension disable/enable. No agent/API endpoint.

Immutable versions are retained; nothing is deleted. Run as the private journal
owner, outside guest/application containers, with an expected head revision.
"""
import argparse
import os
from pathlib import Path

from evidence_store import EvidenceStore
from extension_registry import NAME


def set_enabled(state,name,revision,enabled):
    if not isinstance(name,str) or not NAME.fullmatch(name) or type(revision) is not int or revision<1:
        raise ValueError('exact private extension head required')
    store=EvidenceStore(Path(state)/'evidence')
    try:
        with store.lock,store.db:
            row=store.db.execute('SELECT revision,disabled FROM extension_heads WHERE name=?',(name,)).fetchone()
            if not row or row[0]!=revision:raise ValueError('private extension head conflict')
            sid=store.db.execute('SELECT session FROM extension_versions WHERE name=? AND revision=?',(name,revision)).fetchone()[0]
            store.db.execute('UPDATE extension_heads SET disabled=? WHERE name=? AND revision=?',(0 if enabled else 1,name,revision))
            store._event(sid,'extension.owner_enabled' if enabled else 'extension.owner_disabled',{'name':name,'revision':revision})
    finally:store.db.close()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--state-dir',required=True)
    parser.add_argument('--name',required=True);parser.add_argument('--expected-revision',type=int,required=True)
    parser.add_argument('action',choices=('disable','enable'));args=parser.parse_args();os.umask(0o077)
    set_enabled(args.state_dir,args.name,args.expected_revision,args.action=='enable')
    print('Private extension owner state recorded; immutable versions retained')

if __name__=='__main__':main()
