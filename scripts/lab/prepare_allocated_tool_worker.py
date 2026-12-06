#!/usr/bin/env python3
"""Trusted Actions-only static-job configuration; no root credential output."""
import argparse
import os
from pathlib import Path

from prepare_allocated_worker import private_origin
from provision_analysis import private_write
from quarantine import opaque
from static_scheduler import IMAGE
from tool_worker_protocol import token


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--job-id',required=True);parser.add_argument('--output',required=True)
    args=parser.parse_args();os.umask(0o077)
    master=os.environ.pop('ARTEX_WORKER_DERIVATION_KEY','');origin=private_origin(os.environ.pop('ARTEX_ALLOCATED_CONTROLLER_ORIGIN',''))
    image=os.environ.pop('ARTEX_STATIC_TOOLBOX_IMAGE','');job=opaque(args.job_id)
    if not IMAGE.fullmatch(image):raise ValueError('fixed reviewed immutable toolbox image required')
    output=Path(args.output)
    if not output.is_absolute() or any(p.is_symlink() for p in output.parents):raise ValueError('private absolute output required')
    private_write(output,{'origin':origin,'job_id':job,'token':token(master,job),'image_ref':image})
    print('Private static-job authority written; master, controller identity and job token withheld')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Static worker bootstrap rejected; private details withheld') from None
