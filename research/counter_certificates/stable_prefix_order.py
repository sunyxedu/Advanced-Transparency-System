"""Stable full-key ordering via small leading tags and exact handling of unequal keys in a tag run."""

from math import isqrt

from packed_digit_runs import require


def merge_lcp(encoded, left, right, width_bytes, block_bytes):
    """Runs carry the common prefix in blocks with the preceding key, zero at the start."""
    i = j = 0
    lp = rp = 0
    merged = []
    while i < len(left) and j < len(right):
        if lp == rp:
            common = lp
            take_left = True
            while common * block_bytes < width_bytes:
                start = common * block_bytes
                a = encoded[left[i][0]][start:start+block_bytes]
                b = encoded[right[j][0]][start:start+block_bytes]
                if a != b:
                    take_left = a < b
                    break
                common += 1
        else:
            take_left = lp > rp
            common = min(lp, rp)
        if take_left:
            merged.append((left[i][0], lp))
            i += 1
            rp = common
            if i < len(left):
                lp = left[i][1]
        else:
            merged.append((right[j][0], rp))
            j += 1
            lp = common
            if j < len(right):
                rp = right[j][1]
    rest, at, prefix = (left,i,lp) if i < len(left) else (right,j,rp)
    merged.append((rest[at][0], prefix))
    merged.extend(rest[at+1:])
    return merged


def lcp_order(encoded, block_bytes):
    require(block_bytes > 0, "invalid comparison block")
    if not encoded:
        return []
    width_bytes = len(encoded[0])
    require(all(len(k) == width_bytes for k in encoded), "different full-key widths")
    runs = [[(i,0)] for i in range(len(encoded))]
    while len(runs) > 1:
        joined = [merge_lcp(encoded,runs[i],runs[i+1],width_bytes,block_bytes)
                  for i in range(0,len(runs)-1,2)]
        if len(runs) % 2:
            joined.append(runs[-1])
        runs = joined
    return [i for i,_ in runs[0]]


def indices(keys, width, bits):
    require(0 < bits <= width, "invalid key projection")
    require(all(type(k) is int and k >= 0 and k.bit_length() <= width for k in keys), "key outside ordering domain")
    shift = width - bits
    tags = [k >> shift for k in keys]
    order = sorted(range(len(keys)), key=tags.__getitem__)
    first = 0
    while first < len(order):
        pos = order[first]
        end = first + 1
        while end < len(order) and tags[order[end]] == tags[pos]:
            end += 1
        if any(keys[order[i]] != keys[pos] for i in range(first + 1, end)):
            positions = order[first:end]
            width_bytes = (width + 7) // 8
            block_bytes = (isqrt(width - 1) + 8) // 8
            encoded = [keys[i].to_bytes(width_bytes,"big") for i in positions]
            order[first:end] = [positions[i] for i in lcp_order(encoded,block_bytes)]
        first = end
    return order
