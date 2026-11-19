"""Replay a pinned original policy and verify detached recursive directory answers at historical raw roots."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from random import Random

import balanced_history as balanced
from check_ct_certified_service import policy
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from rfc_catalog_query import consistency_path, verify_consistency
import repeat_directory as repeat
from source_public_sample import load


def check(args):
    data = args.corpus.read_bytes()
    source = load(data,args.verifier,args.ct_log)
    stop = source.end if args.limit is None else min(source.end, source.base+args.limit)
    assert source.base < stop and args.batch > 0
    policy_id = sha256(args.wasm.read_bytes()).digest()
    base_profile = balanced.Profile(256,2,4,13,16)
    fixed = repeat.Profile(256,2,16,13,16,base_profile)
    profiles = (fixed, repeat.degree_profile(256,4,13))
    archives = [balanced.Archive(p,Random(896)) for p in profiles]
    positions = {}
    with policy(args.reader,args.wasm,policy_id) as map_batch, policy(args.reader,args.wasm,policy_id) as map_check:
        for a in range(source.base,stop,args.batch):
            records = source.slice(a,min(stop,a+args.batch))
            labels = map_batch(records)
            cut = len(records)//2
            audited = (map_check(records[:cut]) if cut else []) + map_check(records[cut:])
            assert labels == audited
            for pos,group in enumerate(audited,a):
                for name in set(group):
                    positions.setdefault(name,[]).append(pos)
            projection,heads = manifest.make(policy_id,a,records,labels)
            checked,_ = manifest.make(policy_id,a,records,audited)
            assert projection.statement() == checked.statement()
            for arc in archives:
                old = arc.root
                step = arc.add(heads)
                assert balanced.verify(arc.p,old,checked.rows,step) == arc.root
    query_keys = sorted(positions)
    query_keys = query_keys[::max(1,len(query_keys)//25)] + [b"absent.example.repeat-directory."]
    pins = sorted({source.base, (source.base+stop)//2, stop, *range(source.base+1,stop,max(1,args.batch-1))})
    queries = 0
    for pin in pins:
        at = source.tree.at(pin)
        tip = source.tree.at(stop)
        verify_consistency(pin,stop,at.root,tip.root,consistency_path(tip,pin))
        for name in query_keys:
            k = route(name)
            hits = positions.get(name,())
            for low in {source.base,(pin+source.base)//2,pin}:
                target = tuple(hits[bisect_left(hits,low):bisect_left(hits,pin)])
                for latest in (False,True):
                    result = target[-1:] if latest else target
                    for arc in archives:
                        answer = arc.open(k,low,pin,latest)
                        checked = balanced.read(arc.p,arc.root,k,low,pin,latest,answer)
                        assert tuple(pos for pos,_ in checked) == result
                        for pos,h in checked:
                            assert TreeHash.leaf(source.rows[pos-source.base]) == h
                        queries += 1
    return dict(corpus_sha256=sha256(data).hexdigest(),policy=policy_id.hex(),base=source.base,end=stop,
                original_root=source.tree.at(stop).root.hex(),keys=len(positions),
                incidences=sum(map(len,positions.values())),pins=len(pins),detached_reads=queries,
                directory_roots=[a.root.hex() for a in archives],authority="independent raw policy replay")


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for field in ("corpus","verifier","reader","wasm"):
        p.add_argument(field,type=Path)
    p.add_argument("--ct-log",choices=("argon","sabre"))
    p.add_argument("--batch",type=int,default=16)
    p.add_argument("--limit",type=int)
    print(json.dumps(check(p.parse_args()),indent=2))
