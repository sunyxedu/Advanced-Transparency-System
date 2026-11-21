"""Validate sampled public SIS maps, the two-edge binding simulation geometry and the exact box sampler."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

import numpy as np

from dyadic_sis import Parameters, Vector, interval


def sampler_counts(q, g, left, trap, t):
    r = np.array(trap,dtype=int).reshape(1,-1)
    digits = r.shape[1]
    gadget = np.array([[g**i for i in range(digits)]])
    a = np.concatenate(([[left]],(gadget-left*r) % q),axis=1)[0]
    d = max(g-1, (g-1)*sum(trap))
    accepted = 0
    for target in range(q):
        counts = Counter()
        for x in product(range(-t,t+d+1),repeat=len(a)):
            delta = int((a@x-target) % q)
            digit = np.array([(delta//g**j)%g for j in range(digits)])
            y = np.asarray(x) - np.concatenate((r@digit,digit))
            if max(abs(y)) <= t:
                counts[tuple(y)] += 1
                accepted += 1
        wanted = {y for y in product(range(-t,t+1),repeat=len(a)) if int(a@y)%q == target}
        assert counts.keys() == wanted and set(counts.values()) == {q}
    return accepted


def partitions(max_bits):
    checked = 0
    for h in range(1,max_bits+1):
        b = 1 << h
        for i in range(b):
            reached = []
            for k in range(h):
                start, width = interval(b,((b+i)>>k)^1)
                reached.extend(range(start,start+width))
            assert sorted(reached) == [j for j in range(b) if j != i]
            checked += len(reached)
    return checked


def check(be, actual_size):
    p = be.parameters
    for table in be.bases.values():
        table.validate(p)
    checked = changed = 0
    for b, table in be.bases.items():
        rows = [sha256(b"synthetic immutable row"+i.to_bytes(8,"big")).digest() for i in range(b)]
        c = be.empty_commitment
        for i,row in enumerate(rows):
            c = be.combine(c,be.point(b,i,row))
        z = {}
        for heap in range(1,2*b):
            start, width = interval(b,heap)
            z[heap] = sum((table.z[heap][i-start] @ be.data(rows[i]).astype(be.dtype,copy=False)
                           for i in range(start,start+width)), be.empty_witness.copy())
            want = be.empty_commitment
            for i in range(start,start+width):
                want = be.combine(want,be.point(b,i,rows[i]))
            assert be.residue(table.b[heap] @ z[heap]) == want
        altered = sha256(b"replacement").digest()
        delta = [(0,be.difference(rows[0],altered))]
        updated = be.change(b,c,delta)
        for i in range(b):
            via_runs = be.empty_witness.copy()
            for h,t in enumerate(table.t[i]):
                via_runs += t@z[((b+i)>>h)^1]
            via_direct = be.empty_witness.copy()
            for j in range(b):
                via_direct = be.update_opening(b,i,via_direct,[(j,be.data(rows[j]))])
            assert np.array_equal(via_runs,via_direct)
            be.check(b,i,rows[i],be.wire(c),be.witness_wire(via_runs))
            new = be.update_opening(b,i,via_runs,delta)
            be.check(b,i,altered if not i else rows[i],be.wire(updated),be.witness_wire(new))
            checked += 1
            changed += 1
    return dict(public_fingerprint=be.identity.hex(),public_bytes=actual_size,dimension=p.dimension,modulus_bits=p.q.bit_length(),
                preimage_width=p.m,map_entry_bound=p.bound,largest_sis_bound=p.sis_bound(p.capacity),
                root_bytes=len(be.wire(be.empty_commitment)),point_bytes=len(be.witness_wire(be.empty_witness)),
                direct_openings=checked,updated_openings=changed,disjoint_challenge_pairs=partitions(8),
                enumerated_conditioned_samples=sampler_counts(3,2,2,[1,1],2)+sampler_counts(5,4,2,[1,0],2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters",type=Path)
    parser.add_argument("--create",type=int,help="generate a finite one-dimensional arithmetic fixture into a new file")
    parser.add_argument("--gadget-bits",type=int,default=1)
    parser.add_argument("--trapdoor-bits",type=int,default=1)
    options = parser.parse_args()
    if options.create:
        Vector.generate(Parameters(1,2**89-1,16,options.create,
                                   options.gadget_bits,options.trapdoor_bits)).write(options.parameters)
    print(json.dumps(check(Vector.read(options.parameters),options.parameters.stat().st_size),indent=2))
