"""Enumerate canonical forests and shared direct hash expressions independently of the cost formula."""

from itertools import combinations

from check_vindex_history import rejected
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
import rfc_source_batch as batch


def intervals(start, count):
    leaves = [(i, 1) for i in range(start, start+count)]
    nodes, all_parents = [], set()
    for pos, width in leaves:
        while pos % (2*width) == width and nodes and nodes[-1] == (pos-width, width):
            nodes.pop()
            pos -= width
            width *= 2
            all_parents.add((pos-start, width))
        nodes.append((pos, width))
    return tuple(w for _, w in nodes), all_parents


def check():
    tree = Directory(TreeHash, True)
    raw = [TreeHash.leaf(i.to_bytes(8, "big")) for i in range(300)]
    for leaf in raw:
        tree.append_leaf(leaf)
    trials = subsets = 0
    for n in range(1, 97):
        largest = batch.scale(n)
        parents, shapes = [], {}
        for start in range(2*largest):
            widths, expressions = intervals(start, n)
            if start < largest:
                parents.append(expressions)
            tag = batch.phase(start, n)
            assert widths == batch.widths(n, tag) and shapes.setdefault(widths, tag) == tag
            cut = tree.at(start)
            cursor = 0
            peaks = []
            for bit in reversed(range(start.bit_length())):
                if start & (1 << bit):
                    peaks.append(cut.subroot(cursor, 1 << bit))
                    cursor += 1 << bit
            roots = batch.build_roots(raw[start:start+n], tag)
            args = (start, cut.root, tuple(peaks), n, tag)
            assert batch.append(*args, roots) == tree.at(start+n).root
            if start == 1:
                rejected(batch.append, *args, roots[1:])
                rejected(batch.append, start, bytes(32), tuple(peaks), n, tag, roots)
                assert batch.append(*args, (bytes(32),)+roots[1:]) != tree.at(start+n).root
                if batch.shape_count(n) > 1:
                    rejected(batch.append, start, cut.root, tuple(peaks), n, (tag+1)%batch.shape_count(n), roots)
            assert len(expressions) == n-len(widths) == batch.hash_cost(n, [start])
            trials += 1
        assert set(shapes.values()) == set(range(batch.shape_count(n)))
        assert len(shapes) == batch.shape_count(n)
        assert len(set().union(*parents)) == batch.hash_cost(n, list(range(largest)))
        assert batch.hash_cost(n, list(range(largest))) == (n+1)*(n.bit_length()-1)-2*largest+2
        if largest <= 8:
            for size in range(largest+1):
                for phases in combinations(range(largest), size):
                    assert batch.hash_cost(n, phases) == len(set().union(*(parents[i] for i in phases)))
                    subsets += 1
    return dict(appends=trials, phase_subsets=subsets, largest_test_block=96)


if __name__ == "__main__":
    print(check())
