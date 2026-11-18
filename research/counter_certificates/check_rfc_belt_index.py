"""Original-root historical queries and detached mixed raw/posting state transitions."""

import json
import random
from dataclasses import replace

from check_rfc_catalog_argument import frame, oracle
from check_rfc_typed_belt import reject
from rfc_belt_index import BeltIndex, GENESIS, verify_query, verify_step
from rfc_catalog_query import Query


def check():
    r = random.Random(478)
    keys = [0, 1, 7, 8, 9, 1 << 31, (1 << 32)-1]
    inputs = [(b'', ()), (b'\xff\x00', ()), (frame([7, 7]), [7]), (frame([7, 3]), [7, 3])]
    for i in range(144):
        selected = r.choices(keys+[r.getrandbits(32)], k=r.randrange(6))
        inputs.append((frame(selected, bytes([i])), selected))
    a, state, pins = BeltIndex(), GENESIS, [GENESIS]
    reads = rejected = 0
    for i, (blob, labels) in enumerate(inputs):
        w = a.append(blob)
        assert verify_step(state, blob, w) == a.state
        reject(verify_step, replace(state, raw=bytes(32)), blob, w)
        rejected += 1
        if w.updates:
            reject(verify_step, state, blob, replace(w, updates=w.updates[:-1]))
            rejected += 1
        if len(w.updates)>1:
            reject(verify_step, state, blob, replace(w, updates=w.updates[::-1]))
            rejected += 1
        pins.append(oracle(a.records)[:32])
        state = a.state
        for _ in range(7):
            pin = r.randrange(i+2)
            lo, hi = sorted((r.randrange(pin+1), r.randrange(pin+1)))
            q = Query(r.choice(keys+[17]),lo,hi,bool(r.randrange(2)))
            head = pins[pin] if pin else oracle(())[:32]
            p = a.read(pin,q)
            hits = tuple((j,inputs[j][0]) for j in range(lo,hi) if q.key in inputs[j][1])
            assert verify_query(state,pin,head,q,p) == (hits[-1:] if q.latest else hits)
            if pin and reads%23 == 0:
                reject(verify_query,state,pin,bytes(32),q,p)
                rejected += 1
            if p.posting and p.opening.records and reads%17 == 0:
                reject(verify_query,state,pin,head,q,replace(p,posting=p.raw))
                rejected += 1
            reads += 1
    return dict(transitions=len(inputs), pinned_queries=reads, rejected=rejected)


if __name__=='__main__':
    print(json.dumps(check()))
