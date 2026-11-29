"""Exercise legal missing, future, registered and empty literal queries on original Patricia roots."""

from bisect import bisect_left
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from check_all_key_raw_windows import enumerate_posting
from check_matched_vindex_pages import save_report
from laminar_rank_log import frontier
from native_consistency_cache import coded
from native_literal_distribution import LiteralBitProduct, compile_literal_service
from raw_rfc_lifetimes import RawPlan
from vindex_dated_plan import NativePlan
from vindex_external_audit import Cursor, ExternalAudit, bit, verify_lookup
from vindex_history import verify_positions


def literals(law):
    possibilities = []
    for first in range(0, len(law.bits), 8):
        chars = []
        for byte in range(33, 127):
            weight = 1
            for j, p in enumerate(law.bits[first:first + 8]):
                weight *= p if byte & (128 >> j) else 1 - p
            if weight:
                chars.append((byte, weight))
        possibilities.append(chars)
    for terms in product(*possibilities):
        value = bytes(v for v, _ in terms)
        prob = 1
        for _, rate in terms:
            prob *= rate
        assert law.probability(value) == prob
        yield value, prob


def stock_oracle(stock, raw, mapped, posts, profiles, law, grain):
    raw_base = [0] * len(raw.values)
    map_base = [0] * len(mapped.hashes)
    returned = [0] * raw.n
    stat = Counter()
    covered = Counter()
    alphabet = list(literals(law))
    assert sum(w for _, w in alphabet) == 1
    for epoch, lo, hi, latest, rate in profiles:
        n = raw.dates[epoch]
        head, map_root = stock.root(epoch + 1)
        for key, probability in alphabet:
            weight = rate * probability
            value, path, ticket = stock.lookup(epoch + 1, key)
            verify_lookup(map_root, key, value, path)
            numbers = verify_positions(value, 0, n, lo, hi, latest, stock.window(ticket, lo, hi, latest))
            seq = posts.get(key, ())
            wanted = seq[bisect_left(seq, lo):bisect_left(seq, hi)]
            assert list(numbers) == list(wanted[-1:] if latest else wanted)
            if not head:
                assert value is None
                stat["empty_map_mass"] += weight
                covered["empty"] += 1
            else:
                reader = Cursor(stock.tape, head)
                while reader.v[2]:
                    _, _, code, left, right, _ = reader.v
                    idx = code - 1
                    if idx // 8 == len(key):
                        assert bit(key, idx) == 0
                        covered["zero terminator"] += 1
                    elif idx // 8 > len(key):
                        assert bit(key, idx) == 1
                        covered["ones after terminator"] += 1
                    step = bit(key, idx)
                    map_base[(left if step else right) - 1] += weight
                    reader.at(right if step else left)
                off = reader.v[3]
                size = int.from_bytes(stock._take("keys", off, 2), "big")
                terminal = stock._take("keys", off + 2, size)
                assert (key == terminal) == (value is not None)
                target = {terminal: posts[terminal]}
                # A full-range posting opening leaves no hidden operands, so
                # this literal reference gives the original private root cost.
                root_cost = enumerate_posting([n], target, [[(0, 0, n, False, 1)]], grain)
                if value is not None:
                    stat["positive_mass"] += weight
                    stat["positive_terminal_hashes"] += weight * root_cost
                    stat["positive_posting_hashes"] += weight * enumerate_posting(
                        [n], target, [[(0, lo, hi, latest, 1)]], grain)
                    covered["positive"] += 1
                else:
                    stat["negative_terminal_mass"] += weight
                    stat["negative_terminal_hashes"] += weight * root_cost
                    covered["future" if key in posts else "never"] += 1
            operands = []

            def open_raw(a, span):
                address = coded(raw, epoch, a, span)
                operands.append(address)
                return raw.values[address]

            raw_path = frontier(SimpleNamespace(n=n, root=raw.roots[epoch], subroot=open_raw), numbers)
            stat["map_proof_bytes"] += weight * len(path)
            stat["raw_sibling_bytes"] += weight * len(raw_path)
            for v in operands:
                raw_base[v] += weight
            for pos in numbers:
                returned[pos] += weight
            if operands:
                stat["fixed_outer"] += (len(operands) - 1) * weight
                stat["nonempty_raw"] += weight
            covered["proofs"] += 1
    stat["fixed_hashes"] = stat["fixed_outer"] + stat["positive_posting_hashes"] + stat["negative_terminal_hashes"]
    return raw_base, map_base, returned, stat, covered


def check():
    labels = [[], [], [b"AAAAx"], [b"AAAAy"], [b"A", b"AAAAx"], [b"AA"], [b"CA"], [b"AA", b"CA"],
              [b"AB", b"AAAAz"], [b"BA"], [b"AA", b"A"], [b"C"], [b"AB", b"CA"], [b"ABC"]]
    dates = [1, 2, 3, 4, 5, 7, 8, 10, 11, 13, len(labels)]
    raw = RawPlan([bytes([p % 2]) for p in range(len(labels))], dates)
    posts = defaultdict(list)
    events = []
    for pos, keys in enumerate(labels):
        for key in keys:
            posts[key].append(pos)
            events.append((key, bisect_left(dates, pos + 1) + 1, pos))
    laws = [LiteralBitProduct.from_masks(b"@", bytes([3]), probability=Fraction(2, 3)),
            LiteralBitProduct.from_masks(b"AA", bytes([3, 3])),
            LiteralBitProduct.from_masks(b"ABC", bytes([0, 0, 3]), probability=Fraction(1, 4)),
            LiteralBitProduct.from_masks(b"AAAAx", bytes([0, 0, 0, 0, 3])),
            LiteralBitProduct.from_masks(b"A", bytes([0]))]
    profiles = []
    for e, n in enumerate(dates):
        for lo, hi, last in ((0, n, False), (n // 3, n - n // 7, False), (0, n, True),
                             (n, n, True), (n // 3, n // 2, True)):
            profiles.append((e, lo, hi, last, Fraction(2 + e % 3, 3)))
    covered = Counter()
    with TemporaryDirectory() as tmp:
        stock = ExternalAudit(Path(tmp))
        try:
            stock.build(sorted(events), len(dates))
            original = NativePlan(tmp)
            for law in laws:
                for grain in (1, 3, 8):
                    got = compile_literal_service(raw, original, posts, profiles, law, grain)
                    rb, mb, ret, stats, inventory = stock_oracle(stock, raw, original, posts, profiles, law, grain)
                    assert got["raw_base"] == rb and got["map_base"] == mb and got["returned"] == ret
                    for k in ("nonempty_raw", "fixed_outer", "empty_map_mass", "positive_mass",
                              "negative_terminal_mass", "positive_posting_hashes", "positive_terminal_hashes",
                              "negative_terminal_hashes", "fixed_hashes", "map_proof_bytes", "raw_sibling_bytes"):
                        assert got[k] == stats[k], (k, got[k], stats[k])
                    covered.update(inventory)
        finally:
            stock.close()
    assert all(covered[k] > 0 for k in ("empty", "future", "never", "positive",
                                        "zero terminator", "ones after terminator"))
    print(dict(covered))


def signed(case):
    from bench_all_key_window_archive import AREA
    from bench_backward_radix_store import Native
    from bench_combined_native_archive import authority
    from bench_native_point_cache_gain import FULL
    from check_shared_window_genesis import config
    from check_version_page_service import load
    from check_vindex_dated_storage import LARGE, OLD
    from check_vindex_lifetime_cache import NAMES, RAW
    from joint_native_history_exchange import read_map, read_raw
    from native_point_cache_gain import native_graph
    from native_window_workload import posting_weights, replay

    _, dates, rows, raw, posts, signed_size, pins = load(case)
    native = NativePlan(LARGE if case == "go" else OLD / NAMES[case] / "dated")
    plan = RawPlan(rows, dates)
    edges, _, _, ids = native_graph(native)
    folder = AREA / FULL[case] / "cut-all-keys"
    name = "go" if case.startswith("go") else case
    _, trust, _, wasm, driver, notes = config("go" if name == "go" else "sabre")
    registry = [name, trust.policy, *[str(p.resolve()) for p in (wasm, driver, notes)]]
    assert authority(folder, pins, dates, plan.roots, registry) == signed_size
    with Native(folder) as reader:
        grain = reader.common.grain
    # The anchor first registers after the opening date. Three independent
    # legal bits generate both its future name and never-registered requests.
    eligible = [k for k, seq in posts.items() if dates[0] <= seq[0] < dates[-1] and len(k) >= 3]
    key = min(eligible, key=lambda k: (abs(posts[k][0] - dates[-1] // 2), len(k), k))
    masks = bytearray(len(key))
    alphabet = []
    law = None
    for i, byte in enumerate(key):
        options = [1 << j for j in range(7) if 33 <= byte ^ (1 << j) <= 126]
        if options:
            masks[i] = options[0]
        if sum(v.bit_count() for v in masks) == 3:
            law = LiteralBitProduct.from_masks(key, bytes(masks))
            alphabet = [v for v, _ in literals(law)]
            if any(v not in posts for v in alphabet):
                break
            masks[i] = 0
    assert law is not None and len(alphabet) == 8 and key in alphabet and any(k not in posts for k in alphabet)
    scale = len(alphabet)
    profiles = []
    for e in sorted({0, len(dates) // 2, len(dates) - 1}):
        n = dates[e]
        profiles.extend(((e, 0, n, False, 1), (e, n // 3, n - n // 7, True, 1)))
    got = compile_literal_service(plan, native, posts, profiles, law, grain)
    tasks = [("name", e, literal, a, b, latest) for e, a, b, latest, _ in profiles for literal in alphabet]
    cut = replay(folder, tasks, dates, pins, rows, raw, plan, native, ids, posts, capture=True)
    actual = replay(folder, tasks, dates, pins, rows, raw, plan, native, ids, posts, capture=False)
    assert got["fixed_hashes"] * scale == cut["fixed"]
    for field in ("raw_base", "map_base"):
        assert all(a * scale == b for a, b in zip(got[field], cut[field], strict=True))
    assert actual["output"] == cut["output"] and sum(got["returned"]) * scale == actual["inventory"]["returned_records"]
    actual_map_bytes = actual_raw_sibling_bytes = 0
    with Native(folder) as reader:
        for _, e, literal, lo, hi, latest in tasks:
            reader.common.begin_query()
            reader.held_map_root = pins[e + 1]
            packet = reader.proof(e + 1, dates[e], raw.at(dates[e]).root, [[literal, lo, hi, latest]])
            actual_map_bytes += len(packet[1][0][1])
            actual_raw_sibling_bytes += len(packet[-1])
    assert got["map_proof_bytes"] * scale == actual_map_bytes
    assert got["raw_sibling_bytes"] * scale == actual_raw_sibling_bytes
    assert all(i == value for i, value in enumerate(plan.canon))
    raw_paid = read_raw(folder, plan, RAW / case) | plan.pin_ids
    map_paid = read_map(folder / "cache", native, ids)
    raw_edges = [() if a < 0 else (a, b) for a, b in zip(plan._left, plan._right, strict=True)]
    total = cut["fixed"]
    for graph, prices, cached, rates in ((raw_edges, [1] * len(raw_edges), raw_paid, cut["raw_base"]),
                                         (edges, posting_weights(native, ids, grain), map_paid, cut["map_base"])):
        work = []
        for v, children in enumerate(graph):
            work.append(0 if v in cached else prices[v] + sum(work[c] for c in children))
        total += sum(d * b for d, b in zip(work, rates, strict=True))
    assert total == actual["actual"]
    positive = future = never = 0
    for _, e, literal, *_ in tasks:
        if literal not in posts:
            never += 1
        elif posts[literal][0] >= dates[e]:
            future += 1
        else:
            positive += 1
    assert min(positive, future, never) > 0 and got["positive_mass"] * scale == positive
    # Independent actual Torchwood-compatible original-map queries on every
    # issued size, including old structures that were absent from the panel.
    all_dates = [(e, 0, n, True, 1) for e, n in enumerate(dates)]
    all_rates = compile_literal_service(plan, native, posts, all_dates, law, grain)
    source = ExternalAudit(native.source, existing=True)
    path_bytes = correct = 0
    try:
        for e, n in enumerate(dates):
            _, root = source.root(e + 1)
            assert root == pins[e + 1]
            for k in alphabet:
                value, proof, _ = source.lookup(e + 1, k)
                verify_lookup(root, k, value, proof)
                path_bytes += len(proof)
                present = k in posts and posts[k][0] < n
                assert present == (value is not None)
                correct += present
    finally:
        source.close()
    assert all_rates["map_proof_bytes"] * scale == path_bytes and all_rates["positive_mass"] * scale == correct
    save_report(Path("tmp/all-key-sweep-audit-2026-11-29") / (case + "-literal-wire.json"), dict(
        case=case, signed_size=signed_size, dates=[dates[e] for e in sorted({p[0] for p in profiles})],
        requests=len(tasks), positive=positive, future=future, never=never, producer_hashes=total,
        negative_posting_hashes=int(got["negative_terminal_hashes"] * scale),
        map_proof_bytes=actual_map_bytes, raw_sibling_bytes=actual_raw_sibling_bytes,
        all_date_map_proofs=len(dates) * scale, all_date_map_bytes=path_bytes, proof_sha256=cut["output"]))
    print(case, "signed head size", signed_size, "actual date sizes", [dates[e] for e in sorted({x[0] for x in profiles})],
          "verified", len(tasks), "queries;", positive, "positive,", future, "future,", never, "unregistered;",
          str(got["negative_terminal_hashes"] * scale), "negative-root hashes;",
          total, "complete original producer hashes;", actual_map_bytes, "native map proof bytes;",
          actual_raw_sibling_bytes, "raw sibling bytes;", len(dates) * scale, "verified all-date map proofs;",
          path_bytes, "all-date original map proof bytes;", cut["output"], flush=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", choices=("sabre", "argon", "go49152", "go"))
    args = parser.parse_args()
    if args.source:
        signed(args.source)
    else:
        check()
