"""Attain the batch publication bound at actual single-spend row addresses of a legal log."""

from hashlib import sha256
import json

from causal_graph_cells import Rules
import causal_graph_log as graph
from causal_graph_source import Stamp, consume
from check_batch_hash_frontier import reverse
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from monotone_graph import verify
from rank_page_cover import Directory
from versioned_slot_log import SourceFrame


def run(k, calendar):
    assert k >= 2 and k.bit_count() == 1 and sum(calendar) == k and min(calendar) > 0
    bits = k.bit_length()-1
    p = Rules(b'legal-general-key-log', sha256(b'one key per record').digest(),
              sha256(b'initial state').digest(), sha256(b'original policy').digest(), bits+3)
    tree = Directory(TreeHash, True)
    a = graph.Archive(p, tree, [])
    keys = sorted((f'example-{x}.test'.encode() for x in range(2*k)), key=route)
    assert len(set(map(route,keys))) == len(keys)

    def publish(labels):
        low, old, previous = len(a.records), a.graph.root, a.stamps[-1]
        values = [name+b'\0'+(low+i).to_bytes(8,'big') for i,name in enumerate(labels)]
        for value in values:
            tree.append_leaf(TreeHash.leaf(value))
        names = [(name,) for name in labels]
        source, _ = manifest.make(p.policy, low, values, names, tree_catalogue=True)
        journal = source.statement()
        frame = SourceFrame(previous.continuation, sha256(previous.continuation+journal).digest(), journal)
        a.records.extend(values)
        cut = a.append(frame, names)
        assert consume(p, previous, frame, a.sources[-1])[0] == Stamp.from_cut(len(a.cuts)-1, cut)
        verify(p, old, a.graph.root, a.patches[-1])

    for key in keys:
        publish([key])
    targets = [keys[k-1+reverse(j,bits)] for j in range(k)]
    ids = [2*k + 2*reverse(j,bits) + 1 for j in range(k)]
    assert [a.versions[route(name)][-1][1] for name in targets] == ids
    base = (p.layout.width+2*k)//(2*k)
    levels = [range(base << d, (base+1) << d) for d in range(bits+1)]
    physical = [i for level in levels for i in level]
    pos = total = 0
    for q in calendar:
        before = {i:a.graph.nodes.get(i) for i in physical}
        publish(targets[pos:pos+q])
        assert sorted(i for i in a.deltas[-1] if 2*k <= i < 4*k) == sorted(ids[pos:pos+q])
        for d, level in enumerate(levels):
            actual = sum(before[i] != a.graph.nodes.get(i) for i in level)
            assert actual == min(1 << d, q)
            total += actual
        pos += q
    return total


def main():
    cases = count = total = 0
    for k in (4, 16, 64):
        schedules = [[k], [1]*k, [k//4]*4, [1, k//2, k//4, k//4-1]]
        if k == 4:
            schedules = [[j-i for i,j in zip([0]+cuts, cuts+[k])]
                         for mask in range(1 << (k-1)) for cuts in [[i for i in range(1,k) if mask >> (i-1) & 1]]]
        for calendar in schedules:
            total += run(k, calendar)
            count += len(calendar)
            cases += 1
    return dict(calendars=cases, measured_publications=count, fresh_internal_digests_in_one_aligned_region=total,
                every_level_attained_exact_bound=True, largest_routed_key_set=128)


if __name__ == '__main__':
    print(json.dumps(main()))
