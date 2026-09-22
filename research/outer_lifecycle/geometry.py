"""Binary range-state intervals and the first occurrence of a range count."""
from functools import lru_cache
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'range_lifecycle'))
from compiler import Template, events, stage_index, topology, stream
from lifecycle import state_at


def range_mask(n):
    assert n >= 0
    x = n+1
    return ((x >> 1) & ~x) | (x & (x << 1) & ~(x >> 1))


def select_height(mask, rank):
    """Portable descending select; O(log word_bits) popcount operations."""
    assert 0 <= rank < mask.bit_count()
    low, high = 0, mask.bit_length()
    while high-low > 1:
        middle = (high+low)//2
        count = (mask >> middle).bit_count()
        if rank < count:
            low = middle
        else:
            rank -= count
            mask &= (1 << middle)-1
            high = middle
    assert rank == 0 and mask >> low & 1
    return low


def range_at(n, position):
    state = state_at(n,select_height(range_mask(n),position))
    assert state is not None
    return state


def first_changed(n):
    height = max(state.height for _,state in events(n))
    return (range_mask(n) >> (height+1)).bit_count()


def period(state):
    start = state.first_time()
    exponent = state.last-1 if state.repeated else max(0,state.last-2)
    length = 1 << exponent
    assert (start+1) % length == 0
    return start,start+length,exponent


def score(above, middle, below):
    return int(above == 1 and middle == 0 or above == 0 and middle == 1 and below == 1)


@lru_cache(None)
def minimum_suffix(bits, above, middle, required):
    """Small public digit-DP table; retain the leading two bit states."""
    assert bits >= 0
    if required <= 0:
        return 0
    if bits == 0:
        return 0 if score(above,middle,0) >= required else None
    for bit in (0,1):
        suffix = minimum_suffix(bits-1,middle,bit,max(0,required-score(above,middle,bit)))
        if suffix is not None:
            return (bit << (bits-1))+suffix
    return None


@lru_cache(None)
def first_score(required):
    if required <= 0:
        return 0
    bits = 0
    while True:
        suffix = minimum_suffix(bits,0,1,required)
        if suffix is not None:
            return (1 << bits)+suffix
        bits += 1


def first_activation(state, right_position, activation_count):
    """Earliest checkpoint with this state/prefix and enough younger ranges."""
    start,end,exponent = period(state)
    required = activation_count-right_position-1
    if state.repeated:
        offset = minimum_suffix(exponent,0,1,max(0,required))
    elif state.last >= 2:
        offset = first_score(required-1)
    else:
        offset = 0 if required <= 0 else None
    if offset is None or start+offset >= end:
        return None
    return start+offset
