"""Verify stopped SIS archives, off-path supports, transported openings and arbitrary original pairs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import numpy as np

import external_prefix_caps as caps
from check_prefix_run_forest import geometry_check, rejected
from delayed_run_schedule import Span, locate
from dyadic_sis import Vector
import paced_row_forest as paced
import prefix_run_forest as prefix
import sis_run_forest as sis


def build(p,rows):
    a = sis.Archive(p)
    frozen = {}
    for i,row in enumerate(rows):
        old = a.cuts[-1]
        new, update = a.append(row)
        assert sis.advance(p,old,row,update) == new
        for j in {0,i//2,i}:
            packet = a.opening(i+1,j)
            assert sis.read(p,new,j,packet) == rows[j]
            frozen[i+1,j] = packet
    for (t,i),packet in frozen.items():
        assert a.opening(t,i) == packet
    return a, len(frozen)


def point_in(a,rank,base,count,index):
    b = a.p.degree(rank)
    span = locate(count,b,index)
    run = a.history[rank-1][base+count].cell(span.slot)[0]
    wire = run.job.opening(index) if span.height else a.p.empty_proof
    return span,run.c,a.p.backend.short(wire,a.p.backend.parameters.point_bound(b))


def transported(a, rank, base, old, later, index):
    p,be = a.p,a.p.backend
    b = p.degree(rank)
    before,_,point = point_in(a,rank,base,old,index)
    after,c,want = point_in(a,rank,base,later,index)
    if before == after:
        return False
    old_c,new_c,extra,proofs = a.group_packet(a,rank,base,old,later)
    tape = iter(proofs)
    checked = {}
    for whole,_,leaves in sis.partitions(old,later,b,[be.unit(v) for v in old_c],
                                         [be.unit(v) for v in new_c],[be.unit(v) for v in extra]):
        for span,value in sis.partition(whole,leaves,be.combine):
            if span != whole:
                z = be.short(next(tape), span.width*be.parameters.bound*32*255)
                heap = (b+span.start)//span.width
                assert be.residue(be.bases[b].b[heap] @ z) == value
                checked[span] = z
    assert next(tape,None) is None
    value = a.children[rank-1][base+index]
    for h in range(before.height,after.height):
        sibling = Span(((index >> h)^1) << h, h)
        point += be.bases[b].t[index][h] @ checked[sibling]
    assert np.array_equal(point,want)
    be.check(b,index,value,be.wire(c),be.witness_wire(point))
    return True


def exercise(be,arities,n):
    p = sis.Profile(be,sha256(b"SIS history comparison").digest(),n,arities=arities)
    rows = [sha256(b"SIS record"+i.to_bytes(4,"big")).digest() for i in range(n)]
    a, openings = build(p,rows)
    pairs = moves = supports = largest = 0
    support_sample = None
    for hi in range(n+1):
        old = range(hi+1) if n <= 18 else sorted({0,hi,max(0,hi-1),hi//3,hi//2,2*hi//3})
        for lo in old:
            packet = a.consistency(lo,hi)
            sis.check_consistency(p,a.cuts[lo],a.cuts[hi],packet)
            pairs += 1
            largest = max(largest,len(packet))
            if 0 < lo < hi:
                groups = caps.decode(packet)[3]
                supports += sum(len(g[3]) for g in groups)
                if any(g[3] for g in groups):
                    support_sample = lo,hi,packet
                for r,base,later,_,_ in paced.path(p,hi,lo-1):
                    prior = (lo//p.clocks[r-1].m) % p.degree(r)
                    if 0 < prior < later and moves < 25:
                        moves += sum(transported(a,r,base,prior,later,i) for i in {0,prior-1,prior//2})
    assert moves and support_sample
    lo,hi,packet = support_sample
    fields = caps.decode(packet)
    receipt = next(g[3] for g in fields[3] if g[3])
    receipt[0] = bytes([127])*len(receipt[0])
    rejected(lambda: sis.check_consistency(p,a.cuts[lo],a.cuts[hi],caps.encode(fields)))
    split = n//3
    different = list(rows)
    different[split] = sha256(b"changed row").digest()
    other,_ = build(p,different)
    wire = a.consistency(split,n,later_archive=other)
    sis.check_consistency(p,a.cuts[split],other.cuts[n],wire)
    for lo in (split+1,n-1):
        wire = a.consistency(lo,n,later_archive=other)
        rejected(lambda: sis.check_consistency(p,a.cuts[lo],other.cuts[n],wire))
    return dict(records=n,arities=p.arities,verified_arbitrary_pairs=pairs,historical_points=openings,
                verified_subinterval_vectors=supports,transported_native_points=moves,
                arbitrary_endpoint_and_norm_controls=4,geometry_cases=geometry_check(p,n),largest_prefix_bytes=largest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters",type=Path)
    be=Vector.read(parser.parse_args().parameters)
    print(json.dumps(dict(setup=be.identity.hex(),dense=exercise(be,(8,4),17),mixed=exercise(be,(16,4,4),69)),
                     indent=2))
