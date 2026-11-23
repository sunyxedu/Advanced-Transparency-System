"""Price parity, fingerprint, literal and genesis controls on the same three actual Go or CT subscribers."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_signed_laminar_repair import case_data, native_answers, partial_source
import external_prefix_caps as caps
from fingerprint_laminar_repair import FingerprintRepair, column_packets
from laminar_window_repair import Codec, Plan
from multihead_repair_receiver import best_transport, transport
import pinned_record_repair as pinned
from prefix_moment_archive import P
from shared_window_genesis import record_tape, records
from signed_laminar_payload import digits, record


def price(obj):
    message, method = best_transport(obj)
    assert transport(message) == obj
    return dict(bytes=len(message), codec=method, digest=sha256(message).hexdigest())


def check(case):
    data = case_data(case)
    ids = (1,2,3)
    ds = [data.demands[i] for i in ids]
    n = data.n
    half = n//2
    body_rows = [[1]*n, list(range(1,n+1))]
    # The two hash checks are ordinary RS. The two long payload checks are disjoint half-sums.
    hybrid = FingerprintRepair(n,ds,matrices=(body_rows,[[1]*half,[1]*half]))
    # The one-shot competitor is also a deterministic, fully rank-checked matrix.
    direct_plan = Plan(n,ds)
    direct = Codec(direct_plan,P,
                   [(list(range(1,n+1)) if b-a==n else [1]*(b-a)) for a,b in direct_plan.order])
    mixed = hybrid.publish(data.rows)
    _, width, _, body = mixed
    field_rows = [digits(v,width) for v in data.rows]
    single = [b'LWdirect1',width,b'',b''.join(column_packets(direct,field_rows))]
    wrong = sorted({i for j in ids for group in data.defects[j] for i in group})
    # All receivers use identical independently installed profiles/formulas.
    context = [b'LWauth001',data.calendar,data.signal]
    literals = [['patch',n,wrong,k,record_tape([data.rows[i] for i in wrong],k)] for k in range(3)]
    replay = [['full',n,k,record_tape(data.rows,k)] for k in range(3)]
    def best(objects):
        return min(objects,key=lambda obj:price([context,obj])['bytes'])
    packets = dict(hybrid=mixed, direct=single, pinned=[b'LWsum002',width,n,body], patch=best(literals), full=best(replay))
    roots={q[2] for q in data.questions['ordinary'] if q[1]==n}
    assert len(roots)==1
    held=next(iter(roots))
    results = {}
    for method, obj in packets.items():
        common, _ = best_transport([context,obj])
        authority, transmitted = transport(common)
        readers = []
        for j,d in zip(ids,ds,strict=True):
            cache = data.caches[j]
            side = None
            tries = 0
            if method == 'hybrid':
                fixed, bad = hybrid.recover(transmitted,d,cache)
                assert {d.lo+i for i in bad}==set(sum(data.defects[j],[]))
            elif method == 'direct':
                fixed = [[] for _ in cache]
                local = [None if v is None else digits(v,width) for v in cache]
                stride = direct_plan.total * direct.word_bytes
                for k in range(len(field_rows[0])):
                    flat = transmitted[-1][k*stride:(k+1)*stride]
                    column = [None if v is None else v[k] for v in local]
                    for v,x in zip(fixed,direct.decode(d,column,flat),strict=True): v.append(x)
                fixed = [record(v,width) for v in fixed]
            elif method == 'pinned':
                fixed,tries = pinned.recover(transmitted,d,cache,held)
            elif method == 'patch':
                _,_,points,layout,tape = transmitted
                updates = dict(zip(points,records(tape,layout,len(points)),strict=True))
                fixed = [updates.get(d.lo+i,v) for i,v in enumerate(cache)]
            else:
                _,_,layout,tape=transmitted
                raw = records(tape,layout,n)
                fixed = raw[d.lo:d.hi]
                side = [b'LWside001',n,d.lo,d.hi,record_tape(raw[:d.lo],1),record_tape(raw[d.hi:],1)]
            assert fixed==data.rows[d.lo:d.hi]
            if side is None:side = partial_source(data,j)
            native = native_answers(case,j,fixed,side,authority,data.questions)
            assert all(native[k]['sha256']==sha256(caps.encode(v)).hexdigest() for k,v in data.expected.items())
            if method=='full':
                delivered = common
            else:
                delivered,_ = best_transport([authority,transmitted,side])
            readers.append(dict(receiver=j, combined_context_bytes=len(delivered),
                                admitted_cache_bytes=0 if method=='full' else len(caps.encode(cache)),
                                candidate_positions=tries, native=native))
        results[method] = dict(signed_common=price([context,obj]),repair_only=price(obj),readers=readers)
    return dict(case=case, original_rows=n, payload_digits=len(field_rows[0]), direct_row_words=direct_plan.total,
                payload_rows=hybrid.payload.plan.total,fingerprint_rows=hybrid.tags.plan.total,
                payload_bytes=len(body),fingerprint_bytes=len(mixed[2]),methods=results)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'))
    a=p.parse_args()
    result=check(a.case)
    home=Path('tmp/signed-laminar-repair-2026-11-23')/a.case
    home.mkdir(parents=True,exist_ok=True)
    (home/'fingerprints.json').write_text(json.dumps(result,indent=2)+'\n')
    print(a.case,{k:v['signed_common']['bytes'] for k,v in result['methods'].items()})
