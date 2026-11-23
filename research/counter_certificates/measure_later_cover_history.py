"""Compare a later cumulative boundary and exact-date directories on matched original historical byte windows."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time
from types import SimpleNamespace

from block_lifetime_archive import Reader, pack_archive
from block_lifetime_directory import Publisher
from block_lifetime_source import Pin, read, respond
from check_named_prefix_patricia import inputs, calendar, trace
from ct_balance_log import route
import external_prefix_caps as wire
from later_cover_directory import Boundary
from packed_digit_runs import require


def compare(case, count, cadence, width):
    rows, labels, leaves, sample, trust, mapper_seconds = inputs(case,count)
    dates = calendar(case,count,cadence)
    _, edits, views, parts, _ = trace(labels,leaves,sample,trust,dates)
    origin = sha256(b''.join(v.raw + v.mapping for v in views)).hexdigest()
    from check_four_slot_workloads import load
    _, _, _, anchor = load(case,cadence)
    require(anchor['original_native'] == origin, 'different original source stream')
    versions = {route(name): ([views[e].size for e, _ in history],[node for _, node in history])
                for name, history in parts.items()}
    data = SimpleNamespace(raw=rows,tree=sample.tree,views={'ordinary':views},ordinary=SimpleNamespace(versions=versions))
    frames = [{k.to_bytes(32,'big'): head.posting for _,k,head in frame} for frame in edits]
    positions = defaultdict(list)
    for p, names in enumerate(labels):
        for key in set(names):
            positions[key].append(p)
    hot = Counter({k: len(v) for k,v in positions.items()}).most_common(1)[0][0]
    never = b'not-present-in-historical-source-control'
    require(never not in positions, 'expected a genuine miss')
    keys = sorted(positions)
    rng = Random(8121)
    qs = []
    truth = []
    for e, v in enumerate(views):
        sample_key = rng.choice(edits[e-1])[0] if e and edits[e-1] else hot
        for name, latest, earlier in [(hot, False, False), (sample_key, True, False),
                                       (rng.choice(keys), True, True), (never, False, False)]:
            stop = max(0,v.size-int(earlier))
            lo = max(0,stop-16)
            qs.append([e,stop,sample.tree.at(stop).root,name,lo,stop,latest,v.mapping])
            ps = positions.get(name,[])
            hits = ps[bisect_left(ps,lo):bisect_left(ps,stop)]
            truth.append(tuple((p,rows[p]) for p in (hits[-1:] if latest else hits)))
    results = {}
    for mode in ('immediate', 'own-root', 'later-cover'):
        publisher = Boundary(width) if mode == 'later-cover' else Publisher(1 if mode == 'immediate' else width)
        start = process_time()
        for frame in frames:
            publisher.append(frame)
        publisher.flush()
        publish_time = process_time()-start
        encoded = pack_archive(publisher)
        arc = Reader(encoded)
        size = verify_time = prove_time = 0
        maximum = 0
        for q, expected in zip(qs,truth,strict=True):
            e = q[0]
            u = publisher.covered_at(e) if mode == 'later-cover' else e
            held = Pin(e,views[e],None,u,views[u],publisher.roots[u])
            start = process_time()
            packet = respond(arc,data,q,'ordinary',covering_epoch=u)
            prove_time += process_time()-start
            start = process_time()
            result = read(held,q,packet,'ordinary')
            verify_time += process_time()-start
            require(result == expected, 'different decoded original byte window')
            size += len(packet)
            maximum = max(maximum,len(packet))
        results[mode] = dict(native_joins=publisher.joins, archive_bytes=len(encoded), query_count=len(qs),
            query_bytes=size, max_query_bytes=maximum, publish_cpu=publish_time, prove_cpu=prove_time,verify_cpu=verify_time)
        print(case,mode,results[mode],flush=True)
    out = Path('tmp/block-lifetime-2026-11-23')
    out.mkdir(exist_ok=True,parents=True)
    data = dict(case=case,raw=count,releases=len(dates),window=width,original=origin,
                mapper_seconds=mapper_seconds,answer_sha256=sha256(wire.encode(truth)).hexdigest(),results=results)
    (out/(case+'-windows.json')).write_text(json.dumps(data,indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=('go','sabre','argon'))
    parser.add_argument('--window',type=int,default=64)
    args = parser.parse_args()
    n = {'go':49152,'sabre':8192,'argon':24576}[args.case]
    compare(args.case,n,0 if args.case=='go' else 32,args.window)
