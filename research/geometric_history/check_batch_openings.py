"""Finite independent replay and mutation checks, without timing claims."""

from dataclasses import replace
from itertools import combinations
import json

from .batch_openings import (Atom, Opaque, extend_root, net_open, net_read,
                             peak_frontier, tree_open, tree_read)
from .buffered_transition import Producer
from .counted_history import build_tree


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('invalid proof accepted')


def subsets(size):
    if size <= 8:
        return [q for n in range(size + 1) for q in combinations(range(size), n)]
    return [(), (0,), (size - 1,), tuple(range(size)),
            tuple(range(0, size, 3)), tuple(range(size // 3, 2 * size // 3))]


def main():
    counts = dict(net_reads=0, net_rejects=0, tree_reads=0, tree_rejects=0,
                  appends=0, frontier_rejects=0, union_bounds=0)
    for budget in (40, 120, 400):
        source, direct = Producer(10, budget), []
        for step in range(70):
            slot = len(direct) if step < 12 or step % 5 == 0 else (step * 7) % len(direct)
            if slot == len(direct):
                direct.append(step)
            else:
                direct[slot] = step
            _, cp, _ = source.step(slot)
            for slots in subsets(len(direct)):
                proof = net_open(source.arena, cp, slots)
                result, work = net_read(replace(cp, handle=None), slots, proof)
                assert result == tuple(direct[i] for i in slots)
                bound = sum(min(1 << h, len(slots))
                            for h in range(cp.capacity.bit_length()))
                assert work['positions'] <= bound
                counts['union_bounds'] += 1
                counts['net_reads'] += 1
                if not proof:
                    continue
                for bad in (proof[:-1], proof + proof[:1],
                            (replace(proof[0], body=replace(proof[0].body, last=cp.cut)),)
                            + proof[1:]):
                    rejected(lambda: net_read(cp, slots, bad))
                    counts['net_rejects'] += 1
                for i, item in enumerate(proof):
                    if item.slot_order:
                        bad = proof[:i] + (replace(item, slot_order=item.slot_order + (0,)),) + proof[i+1:]
                        rejected(lambda: net_read(cp, slots, bad))
                        counts['net_rejects'] += 1
                        break
    for n in range(41):
        values = [f'leaf:{i}' for i in range(n)]
        tree = build_tree('batch-check', 'row', values)
        for indices in subsets(n):
            proof = tree_open(tree, indices)
            actual, _ = tree_read('batch-check', 'row', tree.root, n, indices, proof)
            assert actual == tuple(values[i] for i in indices)
            counts['tree_reads'] += 1
            if proof:
                for bad in (proof[:-1], proof + proof[:1]):
                    rejected(lambda: tree_read('batch-check', 'row', tree.root, n, indices, bad))
                    counts['tree_rejects'] += 1
                for i, item in enumerate(proof):
                    changed = Atom('wrong value') if type(item) is Atom else Opaque('0' * 64)
                    bad = proof[:i] + (changed,) + proof[i+1:]
                    rejected(lambda: tree_read('batch-check', 'row', tree.root, n, indices, bad))
                    counts['tree_rejects'] += 1
        for m in range(11):
            new_values = [f'new:{i}' for i in range(m)]
            frontier = peak_frontier(tree)
            count, root, _ = extend_root('batch-check', 'row', n, tree.root, frontier, new_values)
            expected = build_tree('batch-check', 'row', values + new_values)
            assert (count, root) == (expected.count, expected.root)
            counts['appends'] += 1
            for i in range(len(frontier)):
                bad = frontier[:i] + ('0' * 64,) + frontier[i+1:]
                rejected(lambda: extend_root('batch-check', 'row', n, tree.root, bad, new_values))
                counts['frontier_rejects'] += 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
