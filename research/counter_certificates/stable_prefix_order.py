"""Stable full-key ordering via small leading tags and exact handling of unequal keys in a tag run."""

from packed_digit_runs import require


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
            order[first:end] = sorted(order[first:end], key=keys.__getitem__)
        first = end
    return order
