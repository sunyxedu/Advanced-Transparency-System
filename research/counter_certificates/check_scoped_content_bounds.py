"""Verify cut-price certificates against a direct content union and small exhaustive partitions."""

from itertools import combinations
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from certify_scoped_content import Graph, certify, compact_decision, mixed_integer_path
from check_scoped_content_schedule import gadget, vertex_cover
from check_scoped_page_contract import h
from packed_digit_runs import require


def direct(rows, cuts):
    contents, x = set(), 0
    for y in cuts:
        seen = set()
        for group in rows[x:y]:
            for page, value, _ in group:
                if page not in seen:
                    contents.add(value)
                    seen.add(page)
        x = y
    assert x == len(rows)
    return len(contents)


def exercise(rows, cycles, bound, cap):
    graph = Graph.prepare(rows, cycles, bound, cap)
    evidence = certify(graph)
    lower, upper = graph.bounds(evidence["denominator"], evidence["weights"], evidence["cuts"])
    assert upper == direct(rows, evidence["cuts"])
    k = len(rows)
    optimum = None
    checked = 0
    for mask in range(1 << max(0, k-1)):
        cuts = tuple(i for i in range(1, k) if mask >> (i-1) & 1) + ((k,) if k else ())
        if any(x < graph.left[y] for x, y in zip((0,*cuts), cuts)):
            continue
        price = direct(rows, cuts)
        assert graph.content_count(cuts) == price
        optimum = price if optimum is None else min(optimum, price)
        checked += 1
    assert lower <= optimum <= upper
    assert compact_decision(graph, evidence["denominator"], evidence["weights"], optimum)[0] == "exhausted"
    if k:
        assert compact_decision(graph, evidence["denominator"], evidence["weights"], optimum+1)[0] == "exists"
    return checked, lower == upper


def run():
    rng, checked, tight, cases = Random(71), 0, 0, 0
    for k in range(9):
        for _ in range(10):
            rows, current = [], {}
            for _ in range(k):
                row = []
                for a in range(5):
                    if rng.randrange(3):
                        old = current.get(a, h(("init", a)))
                        new = h(rng.randrange(6)) if rng.randrange(3) else old
                        row.append((a, old, new))
                        current[a] = new
                rows.append(row)
            cycles = [rng.randrange(1, 4) for _ in rows]
            total, closed = exercise(rows, cycles, 6, 5)
            checked += total
            tight += closed
            cases += 1
    all_edges = tuple(combinations(range(4), 2))
    covers = 0
    for mask in range(1, 1 << len(all_edges)):
        edges = [edge for i, edge in enumerate(all_edges) if mask>>i & 1]
        rows, cycles = gadget(edges)
        g = Graph.prepare(rows, cycles, 6, 2)
        result = certify(g)
        target = vertex_cover(edges) + len({h("zero")})
        lo, hi = g.bounds(result["denominator"], result["weights"], result["cuts"])
        assert lo <= target <= hi == direct(rows, result["cuts"])
        if lo < target:
            assert compact_decision(g, result["denominator"], result["weights"], target)[0] == "exhausted"
        covers += 1
    return dict(random_cases=cases, feasible_partitions=checked, tight_random=tight, vertex_covers=covers)


def real_frame(folder, segments, *, receipt=None, candidate=None, states=30000000):
    from scoped_vm_groups import load_rows
    from scoped_vm_wire import unpack_scope
    published = json.loads((folder.parent/"group-planned.json").read_text())
    original = json.loads(segments.read_text())
    page_rows = folder/"leaf-rows.jsonl"
    rows = load_rows(page_rows)
    po2 = published["po2"]
    cpu, pages = 4*(1 << po2), 1 << (po2-9)
    native = [record["cycles"]+record["paging"] for record in original]
    plan = json.loads((folder/"partitions.json").read_text())
    require((cpu, pages) == (plan["max_cycles"], plan["max_pages"]), "different worker budgets")
    g = Graph.prepare(rows, native, cpu, pages)
    literal = {}
    packets_digest = sha256()
    for i, row in enumerate(rows):
        packet = (folder/"parts"/f"{i}.scope").read_bytes()
        packets_digest.update(len(packet).to_bytes(8, "big"))
        packets_digest.update(packet)
        _, entered, _ = unpack_scope(packet)
        require(len(row) == len(entered), "different original scope")
        for (page, value, _), (index, body) in zip(row, entered, strict=True):
            require(index == page and literal.setdefault(value, body) == body, "page content or address mismatch")
    require(len(set(literal.values())) == len(literal), "same bytes have different native digest")
    metadata = dict(frame=folder.name, original=published["origin"], signed_root=published["signed_root"],
                    row_hash=sha256(page_rows.read_bytes()).hexdigest(), segment_hash=sha256(segments.read_bytes()).hexdigest(),
                    packets_hash=packets_digest.hexdigest(), max_cycles=cpu, max_pages=pages,
                    segments=len(native), arcs=len(g.tails))
    options = [plan["cuts"][name] for name in ("planned","greedy")]
    previous = dict(zip(("planned", "greedy"), (g.content_count(p) for p in options), strict=True))
    require(previous["planned"] == published["frames"][folder.name]["content_dictionary"],
            "different original planned content dictionary")
    if receipt is not None:
        require(receipt["metadata"] == metadata and receipt["previous"] == previous,
                "different original application or inputs")
        evidence = receipt["evidence"]
    else:
        if candidate is not None:
            options.append(candidate)
        evidence = certify(g, options)
        if evidence["lower"] < evidence["upper"] and candidate is None:
            extra = mixed_integer_path(g)
            if extra and g.content_count(extra) < evidence["upper"]:
                evidence["cuts"], evidence["upper"] = extra, g.content_count(extra)
    lower, upper = g.bounds(evidence["denominator"], evidence["weights"], evidence["cuts"])
    require(upper == evidence["upper"] == direct(rows, evidence["cuts"]), "wrong supplied feasible content count")
    require(lower == evidence["lower"], "incorrect supplied rational lower bound")
    if "decision_states" in evidence or receipt is None and lower < upper:
        cap = evidence.get("decision_states", states)
        require(type(cap) is int and cap >= 0, "invalid frontier budget")
        kind, count = compact_decision(g, evidence["denominator"], evidence["weights"], upper,
                                       state_limit=min(cap,states))
        if "decision_states" in evidence:
            require(kind == "exhausted" and cap == count, "invalid frontier exhaustion")
        if kind == "exhausted":
            evidence["decision_states"], lower = count, upper
    report = dict(metadata=metadata, previous=previous, lower=lower, upper=upper, evidence=evidence)
    if receipt is not None:
        require((receipt["lower"], receipt["upper"]) == (lower, upper), "unsupported claimed optimum")
    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frame", type=Path, help="original scoped service frame directory")
    parser.add_argument("--segments", type=Path, help="original native segments.json")
    parser.add_argument("--verify", type=Path, help="check a saved price/exhaustion certificate without an LP solver")
    parser.add_argument("--candidate", type=Path, help="JSON object with additional feasible cuts")
    parser.add_argument("--save", type=Path, help="save the complete machine-checkable certificate")
    parser.add_argument("--states", type=int, default=30000000,
                        help="maximum coalesced integer frontier states for a stronger lower bound")
    args = parser.parse_args()
    if args.frame is None:
        print(json.dumps(run(), sort_keys=True))
    else:
        require(args.segments is not None, "missing original native segment file")
        report = real_frame(args.frame, args.segments,
                            receipt=json.loads(args.verify.read_text()) if args.verify else None,
                            candidate=json.loads(args.candidate.read_text())["cuts"] if args.candidate else None,
                            states=args.states)
        if args.save is not None:
            args.save.write_text(json.dumps(report, sort_keys=True))
        print(json.dumps({k: report[k] for k in ("previous", "lower", "upper")}, sort_keys=True))
