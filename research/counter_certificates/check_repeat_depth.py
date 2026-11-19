"""Discrete optimal rates and real single-transition embeddings down to a positional repeat proof."""

from functools import lru_cache
from hashlib import shake_256
from random import Random

import balanced_history as balanced
import checkpoint_buffer as buffer
import repeat_directory as repeat
from check_repeat_directory import atom


def rates(height, cap, factors):
    """Return the smallest integral bound on every adjacent ratio and the final bit height."""
    assert min(height, cap, factors) > 0
    lo, hi = 1, height
    while lo < hi:
        k = (lo + hi) // 2
        if (k if factors == 1 else k * min(cap, k ** (factors-1))) >= height:
            hi = k
        else:
            lo = k + 1
    sizes = [height]
    for _ in range(factors-1):
        sizes.append((sizes[-1]+lo-1)//lo)
    assert all(x <= cap for x in sizes[1:])
    assert all(a <= lo*b for a, b in zip(sizes, sizes[1:])) and sizes[-1] <= lo
    return lo, sizes


@lru_cache(None)
def independent(height, cap, factors):
    if factors == 1:
        return height
    return min(max((height+s-1)//s, independent(s, cap, factors-1)) for s in range(1, min(height,cap)+1))


def rate_checks():
    count = 0
    for h in range(1, 75):
        for cap in range(1, min(25,h)+1):
            for r in range(1, 6):
                assert rates(h, cap, r)[0] == independent(h, cap, r)
                count += 1
    return count


def embed(target, warm):
    # The first eight distinct full keys split the previously empty Q=4 terminal.
    prelude = list(dict.fromkeys(target))
    return [*warm, *prelude, *target]


def memberships(op, depths, level=0):
    if not isinstance(op, balanced.PageStep):
        return 0
    links = 0
    part = op.change
    if type(part) is tuple:
        for entry in part:
            if entry.directory is not None:
                depths[level] += 1
                links += memberships(entry.directory, depths, level+1)
    elif type(part) is buffer.Partial:
        for entry in part.steps:
            opening = entry.admission.candidates
            if opening is not None:
                links += len(opening.siblings)
    for child in op.calls:
        links += memberships(child, depths, level)
    return links


def embedded_staircase():
    w = 16384
    bottom = balanced.Profile(w, 2, 32, 40, 4)
    mid = repeat.Profile(w, 2, 128, 40, 4, bottom)
    top = repeat.Profile(w, 2, 256, 40, 4, mid)
    keys = [int.from_bytes(shake_256(b"ordinary-source-name" + i.to_bytes(2,"big")).digest(w//8),"big")
            for i in range(80)]
    assert len({k >> (w-40) for k in keys}) == len(keys)
    leaf_stream = [*keys[:8], *keys[8:24], *keys[8:23]]
    middle_stream = embed(leaf_stream, keys[24:32])
    outer_stream = embed(middle_stream, keys[32:40])
    arc = balanced.Archive(top, Random(1911))
    depths = [0, 0]
    siblings = 0
    for i, k in enumerate(outer_stream):
        child = atom(i)
        old = arc.root
        op = arc.add([(k, child)])
        assert balanced.verify(top,old,[(k,child.ref)],op) == arc.root
        siblings += memberships(op, depths)
    assert depths == [len(middle_stream),len(leaf_stream)]
    assert siblings >= 15*4
    for key in keys[:41]:
        lookup = arc.open(key,0,len(outer_stream),False)
        result = balanced.read(top,arc.root,key,0,len(outer_stream),False,lookup)
        assert tuple(pos for pos,_ in result) == tuple(i for i,k in enumerate(outer_stream) if k == key)
    return len(outer_stream), depths, siblings


def charged_across_ranks():
    w = 1024
    bottom = balanced.Profile(w, 2, 4, 32, 4)
    mid = repeat.Profile(w, 2, 8, 32, 4, bottom)
    top = repeat.Profile(w, 2, 16, 32, 4, mid)
    keys = [int.from_bytes(shake_256(b"hash-derived-key" + bytes([i])).digest(w//8),"big") for i in range(117)]
    assert len({key >> (w-32) for key in keys}) == len(keys)
    rng = Random(977)
    arc = balanced.Archive(top,rng)
    depths, inputs = [0,0], 0
    for pos in range(500):
        packet = rng.sample(keys,rng.choice((1,1,2,7,19)))
        value = atom(pos)
        old = arc.root
        op = arc.add([(k,value) for k in packet])
        assert balanced.verify(top,old,[(k,value.ref) for k in packet],op) == arc.root
        memberships(op,depths)
        inputs += len(packet)
        assert inputs >= depths[0] >= depths[1]
    assert arc.top.rank >= 2 and depths[0] > 0
    return inputs, depths, arc.top.rank


if __name__ == "__main__":
    print("integer rate checks",rate_checks(),flush=True)
    print("nested source inputs, forwarded counts and old siblings",embedded_staircase(),flush=True)
    print("global repeat charges",charged_across_ranks(),flush=True)
