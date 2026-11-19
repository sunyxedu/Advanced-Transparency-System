"""Check the loss budget for nested square-root warmups and their embedding in genuine full-key updates."""

from hashlib import shake_256
from math import ceil, log2
from random import Random

import repeat_directory as repeat
from check_repeat_directory import atom
from check_repeat_depth import memberships


def fraction(height, rounds, overhead, min_degree_ratio):
    # log2(minimum current degree) after j levels is at least
    # 2^-j log2(starting degree) minus twice the log2 occupancy constant.
    loss = 0.0
    for j in range(rounds):
        bound = height / 2**j - 2*log2(min_degree_ratio)
        assert bound > 0
        loss += overhead * 2**(-bound/2)
    return loss


def budgets():
    count = 0
    for q in (8,16,32):
        ratio = 4*q+3
        overhead = 12*q+16
        cutoff = ceil(log2(2*log2(8*overhead*ratio)))+2
        for k in range(cutoff+1,128):
            h = 2**k
            assert fraction(h,k-cutoff,overhead,ratio) < 0.5
            count += 1
    return count


def warm_root():
    width, bits, tags = 16384, 9, 30
    p = repeat.degree_profile(width,bits,tags)
    # Isolate one upper generation with an actual fanout of 352. The independent
    # balanced transition checker receives every interior event individually.
    capacity = 352
    buf = p.new_buffer(Random(171),capacity)
    keys = [int.from_bytes(shake_256(b"nested-source-name" + i.to_bytes(2,"big")).digest(width//8),"big")
            for i in range(72)]
    assert len({k >> (width-tags) for k in keys}) == len(keys)
    seq = keys+keys
    depths = [0,0]
    state = p.empty_buffer
    def append(key):
        nonlocal state
        child = atom(state.size)
        w = buf.advance([(key,child)])
        state = p.advance_buffer(state,[(key,child.ref)],w)
        assert buf.state == state
        if w[0].directory is not None:
            depths[0] += 1
            memberships(w[0].directory,depths,1)
    for k in seq:
        append(k)
    assert buf.repeat.top.rank == 1
    ranks=set()
    while state.size < capacity-1:
        node=buf.repeat.top
        degree=len(node.children)
        ranks.add(degree)
        part=min(degree-node.local.state.size,capacity-1-state.size)
        # Repeat one already installed name for the rest of this child generation.
        selected=keys[(state.size*17)%len(keys)]
        for _ in range(part):
            append(selected)
    assert min(ranks) >= len(keys)/(2*p.bucket.capacity+1) and max(ranks) <= len(keys)/(p.bucket.capacity//2)
    assert depths[0] == capacity-1-len(keys) and depths[1] > 80
    tail=atom(state.size)
    closed,proof=buf.discharge([(keys[0],tail)])
    assert [(k,v.ref) for k,v in closed] == list(p.close_buffer(state,[(keys[0],tail.ref)],proof,capacity))
    for k in keys:
        opening,heads=buf.lookup(k)
        assert p.lookup_buffer(state,k,opening)==tuple(v.ref for v in heads)
    return state.size,depths,sorted(ranks)


if __name__ == "__main__":
    print("uniform geometric loss checks",budgets(),flush=True)
    print("single admissions, surviving nested inputs, child fanouts",warm_root(),flush=True)
