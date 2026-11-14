"""Mass/ancestor identities and actual original-checkpoint witness covers."""

from itertools import product
import json

from .compose_batches import Transition
from .publication_cover import PublicationCover
from .semantic_batches import Producer, verify_batch


def symbolic(weights, counts):
    stack, created, hits, total, work, binary_work = [], [], [], 0, 0, 0
    binary_stack = []
    for i, weight in enumerate(weights):
        total += weight
        hits.append(0)
        mass, start, children = weight, i, []
        while stack and stack[-1][2].bit_length() <= mass.bit_length():
            left = stack.pop()
            start = left[0]
            mass += left[2]
            children.append(left)
        assert all(2 * mass > 3 * child[2] for child in children)
        assert mass == sum(weights[start:i + 1])
        stack.append((start, i + 1, mass))
        created.append(mass)
        work += mass
        for j in range(start, i + 1):
            hits[j] += 1
        assert work == sum(w * d for w, d in zip(weights, hits))
        assert all((3 ** (d - 1)) * w <= (2 ** (d - 1)) * total
                   for w, d in zip(weights, hits))
        assert sum(x[2] for x in stack) == total
        assert all(a[2].bit_length() > b[2].bit_length() for a, b in zip(stack, stack[1:]))
        # An explicit conditional B(m) envelope, not real proof bytes.
        assert sum((3 + 2 * (m.bit_length() - 1)) ** 2 for m in created) <= 132 * total
        binary_work += weight
        value = weight
        while binary_stack and binary_stack[-1].bit_length() <= value.bit_length():
            value += binary_stack.pop()
            binary_work += value
        binary_stack.append(value)
        counts['symbolic_prefixes'] += 1
    return total, work, binary_work


def actual(blocks, budget, counts):
    producer = Producer(width=16, budget=budget)
    cover = PublicationCover(producer.checkpoint)
    for block in blocks:
        records = tuple(block)
        old, new, packet = producer.batch(records)
        emitted = cover.append(Transition(old, new, records, packet))
        assert len(cover.heads) == len(cover.archive.boundaries)
        if records:
            assert emitted is not None
            derived, _ = verify_batch(emitted.old, emitted.new, emitted.records, emitted.packet)
            assert derived == tuple(producer.source.rows[emitted.old.net.cut:emitted.new.net.cut])
            counts['final_witnesses'] += 1
        else:
            assert emitted is None
    expected = tuple(producer.source.rows)
    del producer, old, new, packet, emitted
    assert len(cover.nodes) == sum(bool(x) for x in blocks)
    assert sum(len(x.children) for x in cover.nodes) <= len(cover.nodes)
    for node in cover.nodes:
        assert all(2 * node.mass > 3 * cover.nodes[c].mass for c in node.children)
    for publication in range(len(cover.heads)):
        selected = cover.cover(publication)
        checkpoint = cover.archive.boundaries[0]
        mass = 0
        for node_id in selected:
            node = cover.nodes[node_id]
            transition = cover.witness(node_id)
            assert transition.old == checkpoint
            derived, _ = verify_batch(transition.old, transition.new,
                                       transition.records, transition.packet)
            assert derived == expected[transition.old.net.cut:transition.new.net.cut]
            checkpoint = transition.new
            mass += node.mass
            counts['old_cover_intervals'] += 1
        target = cover.archive.boundaries[publication]
        assert checkpoint == target
        assert mass == target.net.cut - 1 + sum(len(bytes.fromhex(v))
                                                for v in cover.archive.raw.values[:target.raw_count])
        assert all(cover.nodes[a].rank > cover.nodes[b].rank
                   for a, b in zip(selected, selected[1:]))
        counts['original_publications'] += 1
    counts['archived_nodes'] += len(cover.nodes)


def main():
    counts = dict(symbolic_prefixes=0, final_witnesses=0, old_cover_intervals=0,
                  original_publications=0, archived_nodes=0)
    for weights in product((1, 2, 3, 8, 31), repeat=5):
        symbolic(weights, counts)
    for k in range(1, 46):
        weights = tuple(1 << j for j in reversed(range(k + 1))) + (1 << (k + 1),)
        total, final, binary = symbolic(weights, counts)
        assert final <= 2 * total
        assert binary >= (k + 1) * (1 << (k + 1))
        if k >= 8:
            assert binary > 2 * final
        if k == 20:
            counts['separated_family'] = dict(total_mass=total, final_mass_work=final,
                                               binary_mass_work=binary, publications=len(weights))
    for budget in (64, 128, 512):
        small = tuple((str(i).encode() + b'|small',) for i in range(15))
        wide = (b','.join(str(i).encode() for i in range(80)) + b'|wide',)
        actual(((),) + small + ((), wide, (), (b'a|repeat', b'|empty'), ()), budget, counts)
        actual((wide, (), (b'a|one',), (), small[0], small[1], ()), budget, counts)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
