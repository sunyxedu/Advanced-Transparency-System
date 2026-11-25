"""Audit derived catalogues from physical original frames, official policy, independent pins and old cuts."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import unpack
import subprocess
import sys
from time import process_time

from catalog_splice_epoch import verify as carry_verify
from check_causal_native_archive import authority
from check_ct_certified_service import policy
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_catalog_splice_source import OUT
from check_version_page_service import EARLY
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from issued_catalog_splice import verify as issued_verify
from single_catalog_splice import verify as single_verify
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from rank_page_batches import Ed25519
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency
from source_public_sample import load as signed_sample
from vindex_cold_windows import authenticate_raw, raw_signature


def source_kind(case):
    return 'go' if case.startswith('go') else 'sabre' if case.startswith('sabre') else 'argon'


def make_link(case):
    folder = OUT/case
    roots = decode((folder/'splice.audit').read_bytes())[1]
    dates = [decode(msg)[4] for (msg,_),_ in roots]
    end,raw = dates[-1],decode(roots[-1][0][0])[5]
    origin = source_kind(case)
    if case in ('go144','sabre464'):
        large = 'go49152' if origin == 'go' else 'sabre8192'
        args = Path('tmp/streaming-source-2026-11-19/public-go') if origin == 'go' else Path(__file__).with_name('ct_public_prefix.py')
        sample = signed_sample((Path('tmp/checkpoint-boundaries-2026-11-19')/(large+'.json')).read_bytes(),
                               args,None if origin == 'go' else origin)
        base = 49152 if origin == 'go' else 8192
        cutoff = sample.tree.at(base)
        sig = raw_signature(origin,json.loads((EARLY/large/'signed').read_bytes()))
        path = list(consistency_path(cutoff,end))
        root = cutoff.root
    else:
        base,root,path = end,raw,[]
        sig,_,_,_ = authority(case,dates)
    verify_consistency(end,base,raw,root,tuple(path))
    (folder/'source.link').write_bytes(encode([base,root,path,sig]))


def audit(case,modes):
    folder = OUT/case
    origin = source_kind(case)
    _,trust,_,wasm,driver,note = config('go' if origin == 'go' else 'sabre')
    require(sha256(wasm.read_bytes()).digest() == trust.policy,'unapproved raw policy')
    records,keys,accepted = {},{},{}
    dates = None
    totals = {}
    for mode in modes:
        keys[mode] = decode((folder/(mode+'.trust')).read_bytes())
        advertised,records[mode] = decode((folder/(mode+'.audit')).read_bytes())
        require(keys[mode] == advertised and keys[mode][:3] == [case.encode(),mode.encode(),trust.policy],
                'untrusted catalogue enrollment')
        times = [decode(msg)[4] for (msg,_),_ in records[mode]]
        if dates is None:
            dates = times
        require(times == dates and all(a < b for a,b in zip([0,*dates],dates)),'inconsistent original publication times')
        accepted[mode] = []
        totals[mode] = dict(merges=0,auxiliary=0,signatures=0,catalogue_cpu=0.)
    raw = Directory(TreeHash,False)
    count = start = 0
    with (folder/'raw.frames').open('rb') as frames,policy(driver,wasm,trust.policy) as mapper:
        for e,end in enumerate(dates):
            incoming = []
            for p in range(start,end,128):
                batch = []
                for _ in range(min(128,end-p)):
                    length = frames.read(4)
                    require(len(length) == 4, 'incomplete original frame length')
                    size = unpack('>I',length)[0]
                    body = frames.read(size)
                    require(len(body) == size,'incomplete raw payload')
                    batch.append(body)
                values = mapper(batch)
                for j,(body,names) in enumerate(zip(batch,values,strict=True),p):
                    d = TreeHash.leaf(body)
                    raw.append_leaf(d)
                    incoming.extend(leaf(k,j,d) for k in sorted(set(names)))
            raw_head = raw.root()
            for mode in modes:
                (msg,sig),w = records[mode][e]
                require(Ed25519().verify(keys[mode][-1],msg,sig),'wrong historical test-operator signature')
                tag,kind,layout,identity,t,rr,n,pins = decode(msg)
                require(tag == b'CAT-local-release-01' and [kind,layout,identity] == keys[mode][:3]
                        and (t,rr,n) == (end,raw_head,count+len(incoming)), 'wrong independent raw projection')
                fn = single_verify if mode.startswith('single-') else issued_verify if mode.startswith('published-') else carry_verify
                before = process_time()
                accepted[mode],z = fn(count,accepted[mode],incoming,w,mode,claimed=pins)
                costs = totals[mode]
                costs['catalogue_cpu'] += process_time()-before
                costs['merges'] += z
                costs['auxiliary'] += len(w)
                costs['signatures'] += 1
            start,count = end,count+len(incoming)
        require(not frames.read(1),'extra unregistered source data')
    base,root,path,sig = decode((folder/'source.link').read_bytes())
    verify_consistency(start,base,raw.root(),root,tuple(path))
    signed_size = authenticate_raw(origin,base,root,sig,note)
    return dict(case=case,external_signed_size=signed_size,raw=start,raw_root=raw.root().hex(),normalized=count,
                approved_wasm=trust.policy.hex(),issued=len(dates),raw_frame_bytes=(folder/'raw.frames').stat().st_size,
                external_signature_and_consistency_bytes=(folder/'source.link').stat().st_size,verified=totals)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case')
    cli.add_argument('--modes',nargs='+',default=['splice','perfect','published-splice','published-perfect'])
    cli.add_argument('--read',action='store_true')
    cli.add_argument('--report',default='detached-source-audit.json')
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    args = cli.parse_args()
    os.sched_setaffinity(0,{args.core})
    if args.read:
        print(json.dumps(audit(args.case,args.modes)))
    else:
        make_link(args.case)
        report = json.loads(subprocess.check_output([sys.executable,__file__,args.case,'--read','--modes',*args.modes]))
        save_report(OUT/args.case/args.report,report)
        print(args.case,report['issued'],report['normalized'],report['external_signed_size'],flush=True)
