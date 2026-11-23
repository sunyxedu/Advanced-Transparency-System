"""Independently reconstruct the two-ended chronological shape, including phase changes and complete-range counterexamples."""

from functools import cache
from hashlib import sha256
import json
from random import Random

from check_finger_posting import OUT
from finger_posting import cost
import nested_postings as posting
from two_end_kraft_posting import Archive, Codebook, default_budget


def directory(parts, book, backward):
    items = []
    for level, r in parts:
        key = bin(book.at(level))[3:]
        if backward:
            key = "".join("1" if ch == "0" else "0" for ch in key)
        items.append((key, r))
    items.sort(key=lambda p:p[0])
    def rec(a, b, depth):
        if b == a + 1:
            return items[a][1]
        while items[a][0][depth] == items[b - 1][0][depth]:
            depth += 1
        middle = next(i for i in range(a + 1, b) if items[i][0][depth] == "1")
        return posting.join(rec(a, middle, depth + 1), rec(middle, b, depth + 1))
    return rec(0, len(items), 0)


def independent(size, book, perfect):
    if size == 1:
        return perfect(0, 1)
    m = 1 << (size.bit_length() - 2)
    base = [(0, perfect(0, 1))]
    width = 1
    while width < m:
        base.append((width.bit_length(), perfect(width, width)))
        width *= 2
    tail, current, end, width = [], size - m, size, 1
    while current:
        digit = 1 if current % 2 else 2
        a = end - digit * width
        value = perfect(a, width) if digit == 1 else posting.join(perfect(a, width), perfect(a + width, width))
        tail.append((width.bit_length() - 1, value))
        current, end, width = (current - digit) // 2, a, width * 2
    assert end == m
    return posting.join(directory(base, book, False), directory(tail, book, True))


def test(budget, total):
    rng = Random(7002)
    book, other = Codebook(budget), Codebook(budget)
    a = Archive(book)
    data, frozen = [], {}
    @cache
    def perfect(first, width):
        return (posting.atom(3 * first + 1, data[first]) if width == 1 else
                posting.join(perfect(first, width // 2), perfect(first + width // 2, width // 2)))
    inspected = checked = 0
    excess = -100
    ranges = []
    ends = set(range(1, 301)) | {max(1, (1 << j) + d) for j in range(1,total.bit_length() + 1) for d in (-1,0,1)}
    for i in range(total):
        data.append(sha256(i.to_bytes(8, "big")).digest())
        a.append(3 * i + 1, data[-1])
        n = i + 1
        if n not in ends and n != total:
            continue
        assert a.root.ref == independent(n, other, perfect)
        frozen[n] = a.root
        stack = [(a.root, 0)]
        while stack:
            v, depth = stack.pop()
            if v.children:
                stack.extend((c, depth + 1) for c in v.children)
            else:
                p = v.ref.first // 3
                d = min(p + 1, n - p)
                excess = max(excess, depth - budget(d))
                assert depth <= budget(d) + 6
                inspected += 1
        for _ in range(12):
            end = rng.randrange(n + 1)
            start = max(0, end - rng.randrange(17))
            lo, hi = 3 * start, 3 * end
            expect = [(3 * p + 1, data[p]) for p in range(start, end)]
            for last in (False, True):
                proof = posting.prove([a.root], lo, hi, last)
                assert posting.read((a.root.ref,), lo, hi, last, proof) == tuple(expect[-1:] if last else expect)
                checked += 1
        if n >= 16 and not n & (n - 1):
            m = n // 4
            l = m + m // 2 - 1
            forks, hits = cost(a.root, 3 * l + 1, 3 * (l + 1) + 2, False)
            assert len(hits) == 2
            hidden = forks - 1
            assert hidden >= 2 * (m.bit_length() - 2)
            ranges.append([n, hidden, 2 * (m.bit_length() - 2)])
    for n, tree in frozen.items():
        assert tree.ref == independent(n, other, perfect)
    assert a.joins <= 24 * total
    return dict(arrivals=total, exposed_point_depths=inspected, originalRangeReads=checked,
                largest_point_budget_excess=excess, saved_early_snapshots=len(frozen),
                generated_native_joins=a.joins, largest_append=a.maximum, adjacent_middle_pair=ranges,
                level_code_lengths=[x.bit_length() - 1 for x in book.slots])


if __name__ == "__main__":
    results = dict(omega=test(default_budget, 65536),
                   gamma=test(lambda d: 2 + 2 * (d.bit_length() - 1), 8192),
                   staircase=test(lambda d: default_budget(1 << (d - 1).bit_length()), 8192))
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / "kraft-finite.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results))
