"""Independent shape/ideal-hash checks for appending literal suffixes at a canonical count-free root."""

from collections import defaultdict
from functools import lru_cache
from hashlib import sha256
from itertools import combinations


def node(left, right):
    return sha256(b'\x01' + left + right).digest()


def leaf(n):
    return sha256(b'\x00' + n.to_bytes(8, 'big')).digest()


def guards(heights, k):
    # Heights are the strictly increasing left sibling heights seen upwards from the old rightmost leaf.
    t = k.bit_length()  # ceil(log2(k+1)) for positive k
    split = next((i for i, h in enumerate(heights) if h >= t), len(heights))
    exact = dict(enumerate(heights[:split]))
    lower = {}
    if split < len(heights):
        lower[split] = t
    size = sum(1 << h for h in heights[:split]) + k + 1
    if size >= 1 << t:
        d = 0
        while split + d < len(heights) and heights[split + d] == t + d:
            d += 1
        if d:
            exact[split + d - 1] = t + d - 1
        if split + d < len(heights):
            lower[split + d] = t + d + 1
    return exact, lower


def skeleton(heights, k):
    # Treat every opaque old perfect peak as an indivisible, UNIQUE symbol.
    peaks = [(h, ('old', i)) for i, h in reversed(tuple(enumerate(heights)))]
    for j in range(k + 1):  # true old last leaf, followed by the public suffix
        h, last = 0, ('literal', j)
        while peaks and peaks[-1][0] == h:
            _, left = peaks.pop()
            last = (left, last)
            h += 1
        peaks.append((h, last))
    _, out = peaks.pop()
    for _, left in reversed(peaks):
        out = (left, out)
    return out


def check_guards():
    cases = ambiguity = cross_counts = 0
    for k in (1, 2, 3, 4, 5, 7, 8, 12, 16, 25, 32, 63):
        for span in range(9):
            group = {}
            for hs in combinations(range(8), span):
                exact, lower = guards(hs, k)
                sig = tuple(exact.items()), tuple(lower.items())
                shape = skeleton(hs, k)
                if sig not in group:
                    group[sig] = shape
                assert group[sig] == shape
            agreeing = defaultdict(int)
            for hs in combinations(range(8), span):
                shape = skeleton(hs, k)
                for (exact, lower), expected in group.items():
                    if all(hs[i] == h for i, h in exact) and all(hs[i] >= h for i, h in lower):
                        assert shape == expected
                        agreeing[exact, lower] += 1
                        cases += 1
                        if len(exact) < span:
                            ambiguity += 1
            cross_counts += sum(s * (s - 1) for s in agreeing.values())
    return cases, ambiguity, cross_counts


def signature(heights, k):
    tail = k + 1 + sum(1 << h for h in heights)
    # The outermost true old peak is leftmost in the committed sequence.
    for i, h in enumerate(reversed(heights)):
        tail -= 1 << h
        if (1 << h) < tail:
            left = tuple(reversed(heights[:len(heights) - i]))
            total = tail + (1 << h)
            return i, left, (total - 1).bit_length() if i else None
    return len(heights), (), k.bit_length() if heights else None


def recover(term, m, k):
    def markers(v):
        if isinstance(v[0], str):
            return int(v[0] == 'literal')
        return markers(v[0]) + markers(v[1])
    for i in range(m):
        l, r = term
        if l == ('old', m - 1 - i):
            term = r
            continue
        d = markers(l)
        assert 0 < d <= k and markers(r) == k + 1 - d
        b = m - i + (d - 1).bit_count()
        old = (1 << b) - d
        levels = tuple(j for j in reversed(range(old.bit_length())) if old >> j & 1)
        return i, levels, (old + k).bit_length() if i else None
    return m, (), k.bit_length() if m else None


def check_characteristics():
    count = same = 0
    for k in range(1, 34):
        for m in range(9):
            signatures = {}
            skeletons = {}
            for hs in combinations(range(8), m):
                shape = skeleton(hs, k)
                sig = signature(hs, k)
                assert recover(shape, m, k) == sig
                assert signatures.setdefault(sig, shape) == shape and skeletons.setdefault(shape, sig) == sig
                count += 1
            same += len(list(combinations(range(8), m))) - len(signatures)
    return count, same


@lru_cache(maxsize=None)
def root(values):
    if len(values) == 1:
        return leaf(values[0])
    split = 1 << ((len(values) - 1).bit_length() - 1)
    return node(root(values[:split]), root(values[split:]))


def changed_root(values, first, end, replacement):
    if first == 0 and end == len(values):
        return replacement
    split = 1 << ((len(values) - 1).bit_length() - 1)
    if end <= split:
        return node(changed_root(values[:split], first, end, replacement), root(values[split:]))
    assert first >= split
    return node(root(values[:split]), changed_root(values[split:], first - split, end - split, replacement))


def check_doubling():
    attacks = reductions = embedded = 0
    for r in range(1, 6):
        low = [2 * j for j in reversed(range(r))]
        local = 1 + sum(1 << h for h in low)
        for k in (local, 1 << (local - 1).bit_length(), local * 2 + 1):
            for high in ([], [k.bit_length() + 2, k.bit_length() + 1]):
                counts = [1 << h for h in high + low]
                n = 1 + sum(counts)
                old = tuple(2 * i for i in range(n))
                markers = tuple(2 * n + i for i in range(k))
                original = old + markers
                start = sum(counts[:len(high)])
                for w in counts[len(high):]:
                    end = start + w
                    doubled = tuple(v for old_v in old[start:end] for v in (old_v, old_v + 1))
                    alternate = old[:start] + doubled + old[end:]
                    replacement = root(doubled)
                    assert root(alternate) == changed_root(old, start, end, replacement)
                    false_new = changed_root(original, start, end, replacement)
                    assert false_new != root(alternate + markers)
                    attacks += 1
                    embedded += bool(high)
                    start = end
        # Any alleged count answer also has to survive the signed-extension to the marker suffix.
        for n in range(max(1, local - 4), local + 5):
            k = 1 << (n - 1).bit_length()
            old = tuple(2 * i for i in range(n))
            markers = tuple(2 * n + i for i in range(k))
            correct = root(old + markers)
            left = root((old + markers)[:k])
            possible = [k - i for i in range(k) if node(left, root(markers[i:])) == correct]
            assert possible == [n]
            reductions += 1
    return attacks, embedded, reductions


if __name__ == '__main__':
    sig, ambiguous, cross_counts = check_guards()
    shapes, same = check_characteristics()
    attacks, embedded, reductions = check_doubling()
    print(dict(passing_height_assignments=sig, without_all_exact_heights=ambiguous, distinct_length_pairs=cross_counts,
               doubled_peaks=attacks, embedded_at_larger_n=embedded, marker_count_reductions=reductions,
               recovered_signatures=shapes, additional_identical_but_different_count=same))
