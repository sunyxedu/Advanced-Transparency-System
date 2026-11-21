"""Exact whole-word reopening and genesis-replay counts for a growing prefix cache."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Cost:
    requested: int
    regenerated: int
    replayed: int
    replay_jobs: int
    retained: int


def floor_sum(count, modulus, step, offset):
    """Sum floor((step*i+offset)/modulus) on 0 <= i < count."""
    if any(type(x) is not int for x in (count, modulus, step, offset)) or min(count, step, offset) < 0 or modulus < 1:
        raise ValueError("expected nonnegative integers and a positive modulus")
    total = 0
    while True:
        cycles, step = divmod(step, modulus)
        total += cycles*count*(count-1)//2
        cycles, offset = divmod(offset, modulus)
        total += cycles*count
        extent = step*count+offset
        if extent < modulus:
            return total
        count, offset = divmod(extent, modulus)
        modulus, step = step, modulus


def costs(atoms, ratio):
    if type(atoms) is not int or type(ratio) is not int or atoms < 0 or ratio < 1:
        raise ValueError("invalid horizon or cache ratio")
    ratio = min(ratio, max(1, atoms))
    requested = regenerated = replayed = jobs = 0
    size = 1
    while size <= atoms:
        largest = atoms//size
        requested += ((largest+1)//2)*size
        # When t=size*(2i+1), a miss occurs iff ceil(t/ratio) < size.
        last = min(largest, ratio*(size-1)//size)
        count = (last+1)//2
        live = floor_sum(count, ratio, 2*size, size+ratio-1)
        regenerated += size*count-live
        replayed += size*count*count-live
        jobs += count
        size *= 2
    return Cost(requested, regenerated, replayed, jobs, (atoms+ratio-1)//ratio)
