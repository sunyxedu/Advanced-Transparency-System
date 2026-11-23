"""Check native moment witnesses against stock CARRY frames and signed-original mapper replays."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json

from check_cochange_source import data as original
from check_margin_native_moment import OUT, ambiguous
from check_named_prefix_patricia import inputs
from checkpoint_buffer import compact_ref
import external_prefix_caps as caps
from margin_components import components
from margin_inference import Margins
from margin_moment_wire import Fanout, best_exact, encode, label_wire, path_count, read, read_exact
from margin_native_moment import Planner, Weights, direct, frontier, native_moment, pack_moment, reported
from margin_source import AREA, authorise, check_frame
import nested_postings as native
from shared_manifest_source import stored_frame


def stocks(case):
    n = 144 if case == "go" else 464
    s, manifests, source = original(case, n)
    directory = AREA / (case + str(n))
    signed, records = caps.decode((directory / "sample").read_bytes())
    approved = authorise(s.trust, s.host, directory / "receipt", signed, s.notes)
    frames = []
    for ix, (m, record) in enumerate(zip(manifests, records, strict=True), 1):
        base, fields, degrees, raw, path = record
        check_frame(approved, ix, base, fields, degrees, raw, path)
        _, pairs = stored_frame(s, ix - 1, base, base + m.count, rows=True)
        roots = dict(pairs)
        assert {k: v.ref for k, v in roots.items()} == dict(m.rows)
        weights = [((p + ix) % 7) - 2 for p in range(m.count)]
        p = Planner(base, m.count, roots)
        packs = pack_moment(roots, base, weights)
        result = native_moment(p.refs, base, weights, packs)
        assert result == sum(a * b for a, b in zip(weights, degrees))
        frames.append(dict(base=base, rows=m.count, groups=len(roots), unknown_groups=len(p.actual),
                           true_weighted_fanout=result, arbitrary_weight_bytes=sum(map(len, packs.values()))))
    return dict(rows=n, genuine_signed_size=s.sources["ordinary"][2], carry_receipt_sha256=sha256(source.read_bytes()).hexdigest(),
                independent_fanout_receipt_bytes=(directory / "receipt").stat().st_size, frames=frames)


def choose(planner, a, b, degrees):
    """Choose high-cost actual forced holes of both occupancy types, using a bounded disclosed sampling rule."""
    best = {}
    for key in sorted(planner.actual, key=lambda k: (-len(planner.actual[k]), k))[:48]:
        node = planner.roots[key]
        lb, ub = node.ref.first + 1 - planner.base, node.ref.last - planner.base
        actual = set(planner.actual[key])
        eligible = [[] for _ in range(2)]
        for p in range(lb, ub):
            if p not in actual and a[key] < b[p]:
                eligible[int(degrees[p] != 0)].append(p)
        for typ, ps in enumerate(eligible):
            if not ps:
                continue
            for p in ps[::max(1, len(ps) // 28)]:
                score = len(direct(node, [p + planner.base]))
                prior = best.get(typ)
                if prior is None or score > prior[0]:
                    best[typ] = (score, key, p)
    return [(t, *record) for t, record in sorted(best.items())]


def rejected(run):
    try:
        run()
    except (ValueError, TypeError, IndexError, KeyError, AssertionError):
        return True
    raise AssertionError("unexpectedly accepted damaged source evidence")


def replay(case, size):
    raw, names, leaves, sample, trust, _ = inputs(case, size)
    places = defaultdict(list)
    degree = []
    for p, row in enumerate(names):
        keys = set(row)
        degree.append(len(keys))
        for k in keys:
            places[k].append(p)
    roots = {}
    for k, ps in places.items():
        group = native.Group()
        for p in ps:
            group.append(native.Node.single(p, leaves[p]))
        roots[k] = group.root()
    planner = Planner(0, size, roots)
    meta = {k: (ps[0], ps[-1], len(ps)) for k, ps in places.items()}
    scope = Margins(degree, meta)
    a, b, _ = components(scope, planner.actual)
    weights = Weights(0, b)
    unique = {v.ref: v for v in roots.values()}
    optimum = pack_moment(roots, 0, b)
    direct_strong = {}
    for k, actual in planner.actual.items():
        l, h, _ = scope.unknown[k]
        # The direct control independently lists exactly the classified targets of this single row.
        targets = [p for p in range(l, h) if b[p] != a[k]]
        if targets:
            packet = direct(roots[k], targets)
            if packet:
                direct_strong[roots[k].ref] = packet
    assert direct_strong == optimum
    multiple = Counter(n.ref for n in roots.values())
    assert native_moment(planner.refs, 0, b, optimum) == sum(v * c for v, c in zip(b, degree))
    fan = Fanout(0, degree)
    prices = [8 + 32 * path_count(size, p) for p in range(size)]
    queries = []
    for typ, _, key, p in choose(planner, a, b, degree):
        core = direct(roots[key], [p])
        assert reported(frontier(roots[key].ref, core), p) is False
        methods = {}
        for mode, tariff, disabled in (("native", None, False), ("registered", prices, True), ("hybrid", prices, False)):
            options = [planner.solve(key, [p], tariff, complement=c, no_native=disabled)
                       for c in ((False,) if mode == "native" else (False, True))]
            options = [v for v in options if v is not None]
            if not options:
                methods[mode] = None
                continue
            v = min(options, key=lambda item: (item.cost, len(label_wire(item.side))))
            body = encode(v, fan)
            got = read(planner.refs, 0, size, key, [p], body, independent_root=fan.cut.root)
            assert got == sum(c * x for c, x in zip(degree, v.side))
            if not v.purchased:
                assert v.cost >= len(core)
                assert reported(frontier(roots[key].ref, v.packets.get(roots[key].ref, b"")), p) is False
            if v.purchased:
                rejected(lambda: read(planner.refs, 0, size, key, [p], body, independent_root=bytes(32)))
            packed, winner, form, solves = best_exact(planner, key, [p], tariff, fan, no_native=disabled,
                                                      orientations=(False,) if mode == "native" else (False, True))
            verified = read_exact(planner.refs, 0, size, key, [p], packed, independent_root=fan.cut.root)
            assert verified == sum(x * d for x, d in zip(winner.side, degree))
            rejected(lambda: read_exact(planner.refs, 0, size, key, [p], packed + b"x", independent_root=fan.cut.root))
            methods[mode] = dict(native_and_licensed=v.cost, actual_packet=len(body), native=sum(map(len, v.packets.values())),
                                 coupons=len(v.purchased), labels=len(label_wire(v.side)), vertices=v.graph_nodes,
                                 arcs=v.graph_arcs, reverse=v.complement, exact_complete_bytes=len(packed),
                                 exact_native=sum(map(len, winner.packets.values())), exact_points=len(winner.purchased),
                                 exact_label_mode=form, exact_cut_solves=solves)
        ordinary = None
        if scope.cols[p] == 0:
            # The original query already names p. Its registered point plus the public extrema directly rule out all other keys.
            attestation = fan.open(p)
            from rfc_catalog_query import verify_inclusion
            from margin_moment_wire import leaf
            value = int.from_bytes(attestation[4:8], "big")
            verify_inclusion(size, p, leaf(0, p, value), fan.cut.root,
                             tuple(attestation[i:i + 32] for i in range(8, len(attestation), 32)))
            assert value == sum(reported([r], p) is True for r in planner.refs.values())
            ordinary = len(attestation) - 4
        queries.append(dict(nonzero_fanout=bool(typ), route_sha256=sha256(key).hexdigest(), position=p, degrees=degree[p],
                            direct=len(core), ordinary_registered_point=ordinary, methods=methods))
    return dict(case=case, size=size, signed_size=sample.signed_size, signed_raw_prefix=sample.tree.at(size).root.hex(),
                policy=trust.policy.hex(), normalization="original policy replay, terminal-group layout", keys=len(roots),
                distinct_roots=len(unique), uncertain_groups=len(planner.actual), full_strong_native_bytes=sum(map(len, optimum.values())),
                source_group_ref_bytes=sum(len(compact_ref(n.ref)) for n in roots.values()),
                largest_root_multiplicity=max(multiple.values(), default=0), query_comparisons=queries,
                identical_strongest_packets=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", choices=("go", "sabre", "argon"))
    ap.add_argument("--stock", action="store_true")
    args = ap.parse_args()
    if args.stock:
        if args.case == "argon":
            ap.error("no corresponding original stock Argon CARRY")
        results = stocks(args.case)
    else:
        results = replay(args.case, {"go":49152, "sabre":8192, "argon":24576}[args.case])
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (args.case + ("-stock" if args.stock else "-replay") + ".json")).write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results), flush=True)
