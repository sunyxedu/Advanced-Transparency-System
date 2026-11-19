"""Encode original ordinals using the certified, ordered first/last/count of each history root."""

from dataclasses import dataclass

import ordered_positions as ef
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Block:
    low: int
    high: int
    first: tuple
    last: tuple
    minimum: int
    maximum: int


def blocks(roots, low, high):
    result = []
    for root in roots:
        a, b = max(low, root.first), min(high, root.last + 1)
        if a >= b:
            continue
        first = (a,) if a == root.first else ()
        last = (b-1,) if b-1 == root.last and root.last != root.first else ()
        outside = root.last-root.first+1 - (b-a)
        mandatory_outside = int(root.first < a) + int(root.last >= b)
        minimum = max(len(first)+len(last), root.count-outside)
        maximum = min(b-a, root.count-mandatory_outside)
        require(minimum <= maximum, "infeasible authenticated time range")
        result.append(Block(a+len(first), b-len(last), first, last, minimum, maximum))
    return result


def complement(low, high, present):
    result = []
    cursor = low
    for point in present:
        require(type(point) is int and cursor <= point < high, "unordered original positions")
        result.extend(range(cursor,point))
        cursor = point+1
    result.extend(range(cursor,high))
    return result


def read_exact(stream, size):
    value=stream.read(size)
    require(len(value)==size,"truncated range positions")
    return value


def process(roots, low, high, total, *, source=None, stream=None):
    layout = blocks(roots, low, high)
    minimum = sum(b.minimum for b in layout)
    maximum = sum(b.maximum for b in layout)
    require(minimum <= total <= maximum, "impossible original output count")
    encoded, decoded = bytearray(), []
    consumed = 0
    for b in layout:
        minimum -= b.minimum
        maximum -= b.maximum
        lower = max(b.minimum, total-consumed-maximum)
        upper = min(b.maximum, total-consumed-minimum)
        require(lower <= upper, "impossible range split")
        width = ((upper-lower).bit_length()+7)//8
        if stream is None:
            end = consumed
            stop = b.high+len(b.last)
            while end < total and source[end] < stop:
                end += 1
            count = end-consumed
            require(lower <= count <= upper, "wrong original count in history block")
            encoded.extend((count-lower).to_bytes(width,"big"))
        else:
            count = lower+int.from_bytes(read_exact(stream,width),"big")
            require(count <= upper, "invalid boundary count")
        chosen = count-len(b.first)-len(b.last)
        holes = 2*chosen > b.high-b.low
        sparse = b.high-b.low-chosen if holes else chosen
        if stream is None:
            rows = source[consumed:consumed+count]
            require(tuple(rows[:len(b.first)]) == b.first and tuple(rows[count-len(b.last):]) == b.last,
                    "history does not contain its authenticated endpoints")
            interior = rows[len(b.first):count-len(b.last)]
            values = complement(b.low,b.high,interior) if holes else interior
            encoded.extend(ef.encode(b.low,b.high,values))
        else:
            _,lower_bytes,upper_bits = ef.geometry(b.low,b.high,sparse)
            payload = read_exact(stream,lower_bytes+(upper_bits+7)//8)
            values = ef.decode(b.low,b.high,sparse,payload)
            decoded.extend(b.first)
            decoded.extend(complement(b.low,b.high,values) if holes else values)
            decoded.extend(b.last)
        consumed += count
    require(consumed==total,"unassigned original output")
    return bytes(encoded) if stream is None else tuple(decoded)


def encode(roots, low, high, positions):
    return process(roots,low,high,len(positions),source=positions)


def decode(roots, low, high, count, stream):
    return process(roots,low,high,count,stream=stream)
