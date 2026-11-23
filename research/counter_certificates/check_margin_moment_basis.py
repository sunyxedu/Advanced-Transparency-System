"""Audit reuse of independently registered column moments, old native disclosures, and the nested MAX-CUT reduction."""

import argparse
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
from io import BytesIO
from itertools import combinations, product
import json
from random import Random

from check_margin_native_moment import OUT, make
from checkpoint_buffer import compact_ref
from compact_history_read import ref as get_ref
import external_prefix_caps as caps
import margin_moment_basis as basis
import margin_chronological_proof as chrono
from margin_native_moment import Planner, Weights, encode_tree, frontier, native_moment, pack_moment
from packed_digit_runs import require
import nested_postings as native
from rank_page_cover import split_size


def graph_instance(n, edges):
    groups, beta = [], []
    for u, v in edges:
        assert u < v
        for off in (0, 1):
            p = len(beta)
            beta.extend((0, 4 * u + off, 4 * v + 1 - off, 0))
            groups.append((p, p + 1, p + 3))
    priors = [[int(item >= 4 * i) for item in beta] for i in range(1, n)]
    return make(groups, len(beta)), groups, beta, priors


def hardness():
    rng = Random(701)
    checks = 0
    examples = []
    for n in range(2, 6):
        possible = list(combinations(range(n), 2))
        for _ in range(10):
            edges = [e for e in possible if rng.getrandbits(1)] or [possible[0]]
            planner, groups, beta, hs = graph_instance(n, edges)
            price, coefficients, trials = basis.small_dimension(planner.intervals, beta, hs)
            exact = max(sum(mask[u] != mask[v] for u, v in edges) for mask in product((0, 1), repeat=n))
            assert price == 99 * (2 * len(edges) - exact)
            packet = basis.open_score(planner, beta, hs, coefficients)
            assert sum(map(len, packet.values())) == price
            values = [sum(h[p] for group in groups for p in group) for h in hs]
            actual = sum(beta[p] for group in groups for p in group)
            assert basis.check_score(planner.refs, 0, beta, hs, values, coefficients, packet) == actual
            checks += 1
            if len(examples) < n - 1:
                examples.append(dict(vertices=n, edges=len(edges), maximum_cut=exact, attempted=trials,
                                     minimum_native=price, independent_nested_moments=n - 1))
    return checks, examples


def old_cache(planner, prior, oldproof):
    """Rebuild forwarding handles only for NP forks actually revealed by the previous complete native score."""
    values = Weights(planner.base, prior)
    held = {}
    def visit(node):
        if node.ref in held or values.score(node.ref) is not None:
            return
        left, right = node.children
        held[node.ref] = left.ref, right.ref
        visit(left)
        visit(right)
    for root in planner.roots.values():
        visit(root)
    # Every retained pair also authenticates its location in the original aggregate proof.
    actual = native_moment(planner.refs, planner.base, prior, oldproof)
    assert all(native.join(left, right) == parent for parent, (left, right) in held.items())
    return held, actual


def cached_open(planner, beta, held):
    """Use the prior native cache either as bottom-up boundary roots or as a reusable top-down fork dictionary."""
    w = Weights(planner.base, beta)
    old_boundary, checked, new = {}, {}, dict(held)
    topdown = bytearray()
    def bottom(node):
        r = node.ref
        if r in checked:
            return checked[r]
        val = w.score(r)
        if val is None:
            if r in held:
                val = sum(bottom(child) for child in node.children)
            else:
                entry = encode_tree(node, lambda x: w.score(x) is None)
                old_boundary[r] = entry
                val = sum(w.score(x) for x in frontier(r, entry))
        checked[r] = val
        return val
    traversed = set()
    def write(node):
        r = node.ref
        if r in traversed or w.score(r) is not None:
            return
        traversed.add(r)
        l, h = node.children
        if r not in new:
            topdown.extend(compact_ref(l.ref) + compact_ref(h.ref))
            new[r] = l.ref, h.ref
        write(l)
        write(h)
    for node in planner.roots.values():
        write(node)
    received, cache, source = {}, dict(held), BytesIO(topdown)
    def accept(r):
        if r not in received:
            val = w.score(r)
            if val is None:
                if r not in cache:
                    left, right = get_ref(source), get_ref(source)
                    require(native.join(left, right) == r and left.count == split_size(r.count),
                            "bad cached native moment expansion")
                    cache[r] = left, right
                val = sum(accept(x) for x in cache[r])
            received[r] = val
        return received[r]
    a = sum(bottom(n) for n in planner.roots.values())
    assert a == sum(accept(r) for r in planner.refs.values()) and not source.read(1)
    return min(sum(map(len, old_boundary.values())), len(topdown)), a


def finite():
    rng = Random(533)
    checks = rational = malformed = timechecks = jointchecks = 0
    for i in range(160):
        n = rng.randrange(4, 14)
        group = [tuple(j for j in range(n) if rng.getrandbits(1)) for _ in range(rng.randrange(1, 5))]
        planner = make(group, n)
        beta = [rng.randrange(-4, 5) for _ in range(n)]
        h = [rng.randrange(-3, 4) for _ in range(n)]
        expected, t = basis.single(planner.intervals, beta, h)
        prices = {Fraction(0), Fraction(85, 3)}
        for p in range(1, n):
            if h[p] != h[p - 1]:
                prices.add(Fraction(beta[p] - beta[p - 1], h[p] - h[p - 1]))
        values = {v: sum(map(len, basis.open_score(planner, beta, [h], [v]).values())) for v in prices}
        generic, _, _ = basis.small_dimension(planner.intervals, beta, [h])
        assert expected == min(values.values()) == generic == values[t]
        degree = [sum(p in row for row in group) for p in range(n)]
        true = sum(v * w for v, w in zip(beta, degree))
        old = sum(v * w for v, w in zip(h, degree))
        scope = sha256(caps.encode([i, n])).digest()
        claim = basis.prior_claim(scope, h, old)
        pin = sha256(claim).digest()
        packet = basis.encode([t], basis.open_score(planner, beta, [h], [t]))
        assert basis.read(scope, planner.refs, 0, beta, [h], [pin], [claim], packet) == true
        for bad in (basis.prior_claim(scope, h, old + 1), basis.prior_claim(bytes(32), h, old)):
            try:
                basis.read(scope, planner.refs, 0, beta, [h], [pin], [bad], packet)
            except ValueError:
                malformed += 1
            else:
                raise AssertionError("unregistered prior accepted")
        oldproof = pack_moment(planner.roots, 0, h)
        cache, verified = old_cache(planner, h, oldproof)
        assert verified == old and cached_open(planner, beta, cache)[1] == true
        candidates = {p: rng.randrange(0, 150) for p in range(1, n) if rng.randrange(2)}
        native_cost, bought, channel = basis.chronological(planner.intervals, beta, candidates)
        expr = [beta[i] - sum(t for p, t in bought.items() if i < p) for i in range(n)]
        assert channel == expr
        best = None
        for choice in product((0, 1), repeat=len(candidates)):
            cuts = [p for p, yes in zip(candidates, choice, strict=True) if yes]
            weights = [beta[i] - sum(beta[p - 1] - beta[p] for p in cuts if i < p) for i in range(n)]
            attempt = basis.price(planner.intervals, weights) + sum(candidates[p] for p in cuts)
            best = attempt if best is None else min(best, attempt)
        assert native_cost + sum(candidates[p] for p in bought) == best
        timechecks += 1
        if n <= 8:
            auth = chrono.PrefixTotals(scope, degree, sorted(candidates))
            tariff, _, selected, low = chrono.joint_prices(planner.intervals, beta, auth.dates)
            physical = auth.packet(planner, low, selected, joint=True)
            assert chrono.read(scope, auth.cut.root, auth.dates, planner.refs, 0, beta, physical) == true
            options = []
            for flags in product((0, 1), repeat=len(auth.dates)):
                used = {p: beta[p - 1] - beta[p] for p, flag in zip(auth.dates, flags) if flag}
                channel = [v - sum(t for p, t in used.items() if i < p) for i, v in enumerate(beta)]
                options.append(len(auth.packet(planner, channel, used, joint=True)))
            assert len(physical) == min(options) == 12 + tariff
            jointchecks += 1
        rational += t.denominator != 1
        checks += 1
    count, graphs = hardness()
    return dict(one_prior=checks, noninteger_coefficient=rational, wrong_priors_refused=malformed,
                chronological_subset_optima=timechecks, exact_joint_time_packets=jointchecks,
                exact_nested_graphs=count, graph_examples=graphs)


def inspect(planner, beta, h, degree, scope, name, previous, definition):
    total = sum(v * k for v, k in zip(beta, degree))
    old = sum(v * k for v, k in zip(h, degree))
    claim = basis.prior_claim(scope, h, old)
    pin = sha256(claim).digest()
    cost, coefficient = basis.single(planner.intervals, beta, h)
    native = pack_moment(planner.roots, planner.base, beta)
    previous_native = pack_moment(planner.roots, planner.base, h)
    cache, confirmed = old_cache(planner, h, previous_native)
    assert confirmed == old
    cached, obtained = cached_open(planner, beta, cache)
    assert obtained == total
    corrected = basis.open_score(planner, beta, [h], [coefficient])
    assert sum(map(len, corrected.values())) == cost
    wire = basis.encode([coefficient], corrected)
    assert basis.read(scope, planner.refs, planner.base, beta, [h], [pin], [claim], wire) == total
    # Given the complete prior native frontier, every new indisputably needed fork is available in its union with the correction.
    now = Weights(planner.base, beta)
    rest = Weights(planner.base, basis.scaled(beta, [h], [coefficient])[2])
    oldw = Weights(planner.base, h)
    for a, b in planner.intervals:
        if now.changes[a] != now.changes[b - 1]:
            assert oldw.changes[a] != oldw.changes[b - 1] or rest.changes[a] != rest.changes[b - 1]
    return dict(target=name, independent_prior=previous, prior_rule=definition, prior_value=old,
                prior_pin_bytes=len(pin), replayed_prior_claim_bytes=len(claim), coefficient=[coefficient.numerator,coefficient.denominator],
                original_native_bytes=sum(map(len, native.values())), native_after_prior=cost,
                correction_wire_bytes=len(wire), first_native_prior_bytes=sum(map(len, previous_native.values())),
                retained_native_nodes=len(cache), best_literal_cached_response=cached,
                explicit_prior_vector_bytes=len(caps.encode(h)), current_value=total)


def measured(planner, degree, strongest, scope):
    n = planner.n
    first = [int(i < n // 2) for i in range(n)]
    union = [int(i < n // 2 or 3 * n // 4 <= i < 3 * n // 4 + max(1, n // 64)) for i in range(n)]
    candidates = [("old half and another interval", union, "half", first, "p < floor(n/2)"),
                  ("old half and another interval", union, "total", [1] * n, "constant one")]
    if max(strongest, default=0) != min(strongest, default=0):
        middle = (max(strongest) + min(strongest) + 1) // 2
        candidates.append(("all strict incidence levels", strongest, "half", first, "p < floor(n/2)"))
        candidates.append(("all strict incidence levels", strongest, "one earlier level cut",
                           [int(v >= middle) for v in strongest], f"published level >= {middle}"))
    return [inspect(planner, beta, old, degree, scope, name, label, desc) for name, beta, label, old, desc in candidates]


def chronological_comparison(planner, degrees, names, leaves, scope, strongest):
    n = planner.n
    dates = list(range(512, n, 512))
    auth = chrono.PrefixTotals(scope, degrees, dates)
    spans, start = [], 0
    for end in [*dates, n]:
        buckets = defaultdict(native.Group)
        for p in range(start, end):
            for key in set(names[p]):
                buckets[key].append(native.Node.single(p, leaves[p]))
        spans.append((start, end, {key: group.root() for key, group in buckets.items()}))
        start = end
    # These public time-count queries have some genuine changes on the licensed clock, plus short intervening windows.
    intervals = [int((i // 512) % 2 == 1 or i % 4096 in range(112, 131)) for i in range(n)]
    output = []
    for label, beta in (("clock windows plus small intervals", intervals), ("all strict levels", strongest)):
        true = sum(b * d for b, d in zip(beta, degrees))
        direct = pack_moment(planner.roots, 0, beta)
        baseline = sum(map(len, direct.values()))
        # A distinct, already-established size-512 group directory is another first-class control.
        partition = 0
        local_value = 0
        for a, b, roots in spans:
            packet = pack_moment(roots, a, beta[a:b])
            partition += sum(map(len, packet.values()))
            local_value += native_moment({k: v.ref for k, v in roots.items()}, a, beta[a:b], packet)
        assert local_value == true
        methods = {}
        for kind, costs in (("separate_position_openings", auth.prices()), ("already_held_totals", dict.fromkeys(dates, 0))):
            required, bought, rest = basis.chronological(planner.intervals, beta, costs)
            proof = auth.packet(planner, rest, bought)
            result = chrono.read(scope, auth.cut.root, dates, planner.refs, 0, beta, proof)
            assert result == true and len(proof) == 12 + required + sum(auth.prices()[p] for p in bought)
            if bought:
                try:
                    chrono.read(scope, bytes(32), dates, planner.refs, 0, beta, proof)
                except ValueError:
                    pass
                else:
                    raise AssertionError("accepted unregistered historical totals")
            methods[kind] = dict(native=required, selected=len(bought), objective=required+sum(costs[p] for p in bought),
                                 proof_with_actual_paths=len(proof))
        cost, needed, paid, shifted = chrono.joint_prices(planner.intervals, beta, dates)
        joint = auth.packet(planner, shifted, paid, joint=True)
        assert len(joint) == cost + 12 and chrono.read(scope, auth.cut.root, dates, planner.refs, 0, beta, joint) == true
        methods["shared_position_openings"] = dict(native=needed, selected=len(paid), objective=cost,
                                                  proof_with_actual_paths=len(joint),
                                                  extra_zero_coefficient=sum(t == 0 for t in paid.values()))
        output.append(dict(query=label, native_alone=baseline, independent_time_partition_native=partition,
                           independent_time_partition_headers=sum(len(roots) for _, _, roots in spans), available=len(dates),
                           methods=methods))
    return output


def real(case, stock):
    from check_cochange_source import data as original
    from margin_components import components
    from margin_inference import Margins
    if stock:
        from margin_source import AREA, authorise, check_frame
        from shared_manifest_source import stored_frame
        n = 144 if case == "go" else 464
        s, manifests, carry = original(case, n)
        home = AREA / (case + str(n))
        signed, fields = caps.decode((home / "sample").read_bytes())
        approved = authorise(s.trust, s.host, home / "receipt", signed, s.notes)
        rows = []
        for i, (m, rec) in enumerate(zip(manifests, fields, strict=True), 1):
            base, table, d, raw, path = rec
            check_frame(approved, i, base, table, d, raw, path)
            _, group = stored_frame(s, i - 1, base, base + m.count, rows=True)
            planner = Planner(base, m.count, dict(group))
            assert planner.refs == dict(m.rows)
            scope = sha256(caps.encode([approved, i, m.statement()])).digest()
            rows.append(measured(planner, d, [0] * m.count, scope))
        return dict(case=case, input="installed stock CARRY and full fanout receipt, then store prior scalar only",
                    signed=s.sources["ordinary"][2], checked_frames=len(rows), stock_receipt_bytes=(home / "receipt").stat().st_size,
                    original_carry=sha256(carry.read_bytes()).hexdigest(), measures=rows)
    from check_named_prefix_patricia import inputs
    n = {"go":49152, "sabre":8192, "argon":24576}[case]
    _, names, hashes, sample, trust, _ = inputs(case, n)
    grouped = defaultdict(list)
    degrees = []
    for p, items in enumerate(names):
        part = set(items)
        degrees.append(len(part))
        for k in part:
            grouped[k].append(p)
    groups = []
    for k in sorted(grouped):
        group = native.Group()
        for p in grouped[k]:
            group.append(native.Node.single(p, hashes[p]))
        groups.append((k, group.root()))
    planner = Planner(0, n, dict(groups))
    meta = {k: (p[0], p[-1], len(p)) for k, p in grouped.items()}
    _, strongest, _ = components(Margins(degrees, meta), planner.actual)
    scope = sha256(caps.encode([trust.policy, sample.tree.at(n).root,
                                [(k, node.ref.encode()) for k, node in groups]])).digest()
    return dict(case=case, raw=n, input="signed raw prefix and original WASM replay; newly formed terminal group layout",
                signed=sample.signed_size, scope=scope.hex(), degree_vector_bytes=len(caps.encode(degrees)),
                independent_full_degrees_native_bytes=0, measures=measured(planner, degrees, strongest, scope),
                chronological=chronological_comparison(planner, degrees, names, hashes, scope, strongest))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", choices=("test", "go", "sabre", "argon"))
    ap.add_argument("--stock", action="store_true")
    a = ap.parse_args()
    if a.stock and a.case not in ("go", "sabre"):
        ap.error("available stock source frames are Go144 and Sabre464")
    result = finite() if a.case == "test" else real(a.case, a.stock)
    name = "basis-" + a.case + ("-stock" if a.stock else "")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (name + ".json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
