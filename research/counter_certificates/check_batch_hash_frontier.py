"""Count native binary hash operations across batches and certify the extremal publication schedules."""

from hashlib import sha256
from itertools import combinations
import json

from batch_hash_frontier import Tree, check, shape, stream_check
from check_causal_graph_log import reject


def tag(i):
    return sha256(i.to_bytes(8, 'big')).digest()


def reverse(i, bits):
    return int(format(i, '0%db' % bits)[::-1], 2)


def ancestors(height, keys):
    return sum(len({x >> (height-d) for x in keys}) for d in range(height))


def main():
    cases = hashed = 0
    for height in range(1, 11):
        size = 1 << height
        for q in sorted({1, 2, size//2, size-1, size} | {min(size, 1+(1 << d)) for d in range(height)}):
            leaves = [tag(i) for i in range(size)]
            ops = 0

            def join(left, right):
                nonlocal ops
                ops += 1
                return sha256(left+right).digest()

            indices = sorted(reverse(j, height) for j in range(q))
            extreme = sum(min(1 << d, q) for d in range(height))
            assert ancestors(height, indices) == extreme
            if size <= 8:
                assert max(ancestors(height, subset) for subset in combinations(range(size), q)) == extreme
            tree = Tree(leaves, join)
            before = tree.nodes[1]
            changes = [(i, leaves[i], tag(i+size)) for i in indices]
            ops = 0
            w = tree.witness(changes)
            buckets, depth = shape(size, q)
            assert ops == q*depth + buckets-1
            hashed += ops
            assert check(join, size, changes, w) == (before, tree.nodes[1])
            for i, _, final in changes:
                leaves[i] = final
            assert Tree(leaves, join).nodes[1] == tree.nodes[1]
            reads = [(i, leaves[i], leaves[i]) for i in indices]
            assert check(join, size, reads, tree.witness(reads, read_only=True)) == (tree.nodes[1], tree.nodes[1])
            ordered = tree.stream(reads, read_only=True)
            assert stream_check(join, size, reads, ordered) == (tree.nodes[1], tree.nodes[1])
            wrong = list(ordered)
            wrong[2] = bytes(buckets)
            reject(lambda: stream_check(join, size, reads, wrong))
            if q > 1:
                reject(lambda: check(join, size, changes[::-1], w))
            cases += 1
    return dict(calendars=cases, hash_operations_checked=hashed, largest_capacity=1 << height)


if __name__ == '__main__':
    print(json.dumps(main()))
