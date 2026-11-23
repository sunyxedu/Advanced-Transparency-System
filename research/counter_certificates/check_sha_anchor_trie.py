"""Check published native-prefix alias pricing, and contrast suffix agreement with hidden-prefix reachability."""

from itertools import combinations
from math import inf
from random import Random
import json

from sha256_prefix_work import padded
from sha_anchor_trie import optimize


def reference(parent, edge_fee, cv_fee, endpoint_fee, needed):
    n = len(parent)
    best = inf
    for k in range(len(needed), n):
        for listed in combinations(range(1, n), k):
            edges = set(listed)
            if not needed <= edges:
                continue
            parents = {parent[u] for u in edges}
            # Every maximal selected path must end at an anchored numerical digest. A component
            # starts with one supplied digest regardless of the number of selected child branches.
            sinks = edges - parents
            sources = parents - edges
            cost = (sum(edge_fee[u] for u in edges) + sum(endpoint_fee[u] for u in sinks)
                    + sum(min(cv_fee[u], endpoint_fee[u]) for u in sources))
            best = min(best, cost)
    return best


def check_plan(parent, edge_fee, cv_fee, endpoint_fee, needed):
    best = reference(parent, edge_fee, cv_fee, endpoint_fee, needed)
    if best == inf:
        try:
            optimize(parent, edge_fee, cv_fee, endpoint_fee, needed)
        except ValueError:
            return
        raise AssertionError("unanchored demanded bytes")
    cost, edges, anchors, feeds = optimize(parent, edge_fee, cv_fee, endpoint_fee, needed)
    assert cost == best and needed <= edges
    from_source = set(feeds) | set(anchors)
    for u in sorted(edges):
        assert parent[u] in from_source
        from_source.add(u)
    to_anchor = set(anchors)
    for u in sorted(edges, reverse=True):
        assert u in to_anchor
        to_anchor.add(parent[u])
    assert (sum(edge_fee[u] for u in edges) + sum(cv_fee[u] for u in feeds)
            + sum(endpoint_fee[u] for u in anchors)) == cost


def toy_separation():
    # Symbolic freely generated states make honest fixed-initial-state hashes injective.
    iv = ("valid-iv",)
    def compress(state, block):
        if state[0] == "unreachable":
            return state[1]
        return "honest-compression", state, block
    def digest(raw):
        value = iv
        v = padded(b"\x00" + raw)
        for i in range(0, len(v), 64):
            value = compress(value, v[i:i + 64])
        return value
    known = b"A" * 74
    altered = b"B" * 74
    target = digest(known)
    wrong_last = padded(b"\x00" + altered)[-64:]
    assert digest(altered) != target and compress(("unreachable", target), wrong_last) == target
    return True


def math():
    rng = Random(621)
    total = 0
    for n in range(1, 10):
        for _ in range(150):
            parent = [-1, *(rng.randrange(i) for i in range(1, n))]
            edge_fee = [rng.randrange(7) for _ in parent]
            cv_fee = [rng.randrange(5) for _ in parent]
            endpoint_fee = [inf if rng.randrange(4) else rng.randrange(8) for _ in parent]
            needed = {i for i in range(1, n) if not rng.randrange(3)}
            check_plan(parent, edge_fee, cv_fee, endpoint_fee, needed)
            total += 1
    # At the one truly shared first-block vertex, a different valid short descendant suffices if and
    # only if the original long record was independently bound to that same vertex at that depth.
    length = 1000
    parent = [-1, 0, 1, 1, *range(3, length + 2)]
    n = len(parent)
    anchors = [inf] * n
    anchors[2] = anchors[-1] = 0
    alias = optimize(parent, [1] * n, [0] * n, anchors, [1])[0]
    assert alias == 2
    return dict(priced_tries=total, fixed_iv_countermodel=toy_separation(), authenticated_alias_steps=alias,
                only_long_occurrence_steps=length + 1)


def signatures(case):
    from check_shared_native_histories import obtain
    from ct_cold_disclosure import TreeHash
    n = {"go": 144, "sabre": 464}[case]
    s = obtain(case, n)
    parent, edges, leaves = [-1], {}, []
    for i, payload in enumerate(s.raw):
        assert TreeHash.leaf(payload) == s.tree.at(n).subroot(i, 1)
        blocks = padded(b"\x00" + payload)
        v, path = 0, []
        for k in range(0, len(blocks), 64):
            edge = v, blocks[k:k + 64]
            if edge not in edges:
                edges[edge] = len(parent)
                parent.append(v)
            v = edges[edge]
            path.append(v)
        leaves.append(path)
    destinations = [inf] * len(parent)
    for path in leaves:
        destinations[path[-1]] = 0
    samples = {}
    for name, ids in [("all_first", range(n)), ("every_eighth_first", range(0, n, 8))]:
        wanted = {leaves[i][0] for i in ids}
        direct = sum(len(leaves[i]) for i in ids)
        # This smaller direct arm also shares repeated identical *required* native calls.
        fixed_routes = len({u for i in ids for u in leaves[i]})
        cut = optimize(parent, [1] * len(parent), [0] * len(parent), destinations, wanted)
        samples[name] = dict(required_unique_first_nodes=len(wanted), independent_compressions=direct,
                             fixed_routes_with_hash_consing=fixed_routes, previously_bound_global_trie=cut[0],
                             used_endpoints=len(cut[2]))
    return dict(leaf_count=n, true_signed_head=s.sources["ordinary"][2],
                prefix_vertices=len(parent), individual_compressions=sum(map(len, leaves)), samples=samples)


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case", choices=("math", "go", "sabre"))
    mode = p.parse_args().case
    print(json.dumps(math() if mode == "math" else signatures(mode), indent=2))
