"""Time complete archived multiproofs on the previously verified, byte-identical request roster."""

import argparse
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median

from bench_split_native_service import measure, opened
from bench_vindex_dated_storage import Original
from check_bounded_native_service import OUT
from check_matched_vindex_pages import CASES, save_report
from check_signed_mpt_projection import AREA as SIDE
from check_version_page_service import batches
from check_vindex_dated_storage import OLD, LARGE, LONG
from compact_manifest_projection import natural
from external_prefix_caps import decode, encode
from monotone_graph import Reader
from native66_shared_opening import prove as old_prove
from native_bounded_custody import Cache
from native_bounded_proof import prove, ordinary
from native_parent_projection import prove as parent_prove, verify
from packed_digit_runs import require
from vindex_dated_storage import Archive
from vindex_external_audit import EMPTY


def run(case,core,repetitions):
    os.sched_setaffinity(0,{core})
    name = CASES[case]
    saved = OUT/case
    checked = json.loads((saved/'verified.json').read_text())
    if case == 'go':
        loc = LARGE
        heads = json.loads((LONG/'all-multi-independent.json').read_text())
        dates = [r['size'] for r in heads]
        pins = [EMPTY,*[bytes.fromhex(r['map']) for r in heads]]
        _,posts = decode((LONG/'mapped.cbor').read_bytes())
    else:
        loc = OLD/name/'dated'
        heads = [json.loads(line) for line in (loc.parent/'upstream.jsonl').read_bytes().splitlines()]
        dates = [r['End'] for r in heads[1:]]
        pins = [bytes.fromhex(r['Map']) for r in heads]
        posts = defaultdict(list)
        for line in (loc.parent/'events.sorted').read_bytes().splitlines():
            k,p,_ = line.split()
            posts[k].append(int(p,16))
    folder = SIDE/(case+'-16')
    template = decode((folder/'native.packet').read_bytes())
    issued = sorted({v[0] for v in template[5]+template[6]})
    pool = batches(dates,posts,9217)
    qs = [pool[(len(pool)-1)*k//31] for k in range(32)]+[(len(dates),issued)]
    require(sha256(encode(qs)).hexdigest() == checked['common_request_sha256'], 'different authenticated workload')
    result = {}
    with ExitStack() as stack:
        db = opened(stack,Archive(folder,loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        full = opened(stack,Archive(folder/'all-proper',loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        old = opened(stack,Original(loc,True))
        methods = {'old66':lambda e,k:old_prove(old,e,k), 'all-proper':lambda e,k:parent_prove(full,e,k,literal=full._hash)}
        for name in checked['results']:
            store = opened(stack,Cache(saved/name,db.meta.config[0]))
            methods[name] = lambda e,k,store=store:prove(db,e,k,store)
        gold = [old_prove(old,e,k)[0] for e,k in qs]
        values = [[old.lookup(e,k)[0] for k in ks] for e,ks in qs]
        funcs, expected = {}, {}
        for name,method in methods.items():
            wires = [method(e,k)[0] for e,k in qs]
            for packet,(e,ks),required in zip(wires,qs,gold,strict=True):
                require(ordinary(pins[e],ks,packet)[0] == required, 'wrong ordinary point proof')
            representative = next((i for i,w in enumerate(wires) if w[5] == 6),
                                  next(i for i,w in enumerate(wires) if len(w) > 40))
            wire = wires[representative]
            e,keys = qs[representative]
            corrupt = bytearray(wire)
            corrupt[-1] ^= 1
            bad = [corrupt,wire+b'\0']
            if wire[5] == 6:
                src = Reader(wire)
                src.take(6)
                src.take(natural(src))
                require(natural(src) == 0,'unexpected hint area')
                n = natural(src)
                invalid = bytearray(wire)
                invalid[src.at:src.at+n] = bytes(n)
                bad.append(invalid)
            for damaged in bad:
                try:
                    verify(pins[e],keys,bytes(damaged))
                except ValueError:
                    pass
                else:
                    raise ValueError('forged or noncanonical native side packet accepted')
            def serve(fn=method):
                return [fn(e,k)[0] for e,k in qs]
            def receive(packets=wires):
                outputs = []
                for (e,ks),packet in zip(qs,packets,strict=True):
                    view, _ = verify(pins[e],ks,packet)
                    outputs.append([view.lookup(k) for k in ks])
                return outputs
            result[name] = {}
            for phase,fn,wanted in [('server',serve,wires),('receiver',receive,values)]:
                require(fn() == wanted, 'warm proof differs')
                funcs[name,phase],expected[name,phase] = fn,wanted
                result[name][phase] = []
        order = list(funcs)
        rng = Random(72863)
        for _ in range(repetitions):
            rng.shuffle(order)
            for name,phase in order:
                value,cpu,wall = measure(funcs[name,phase],1)
                require(value == expected[name,phase], 'timed native response differs')
                result[name][phase].append(dict(cpu_us=cpu/len(qs),wall_us=wall/len(qs)))
    centers = {k:{p:{t:median(v[t] for v in samples) for t in ('cpu_us','wall_us')}
                  for p,samples in phases.items()} for k,phases in result.items()}
    save_report(saved/'timing.json',dict(requests=len(qs),core=core,repetitions=repetitions,
                samples=result,medians_us_per_transaction=centers))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case',choices=CASES)
    parser.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    parser.add_argument('--repeats',type=int,default=5)
    args = parser.parse_args()
    require(args.repeats > 0,'invalid timing rounds')
    run(args.case,args.core,args.repeats)
