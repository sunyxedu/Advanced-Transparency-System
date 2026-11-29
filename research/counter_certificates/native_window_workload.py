"""Compile complete single-name, original-row and consistency proofs with the original stock reader."""

from bisect import bisect_left
from collections import Counter
from contextlib import ExitStack
from functools import lru_cache
from hashlib import sha256
from random import Random
from types import SimpleNamespace
from unittest.mock import patch

from bench_backward_radix_store import Native, native_verify
from all_key_posting_windows import posting_costs
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from native_consistency_cache import coded
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path, consistency_path, verify_consistency, verify_inclusion


def questions(dates, posts, seed):
    rng = Random(seed)
    births = sorted((vs[0], key) for key, vs in posts.items())
    first = [t for t, _ in births]
    hot = sorted(posts, key=lambda k: (-len(posts[k]), k))[:24]
    missing = b"!!absent-native-history!!"
    require(missing not in posts, "test absence literal appears in the genuine raw stream")
    out = []
    for e, n in enumerate(dates):
        size = bisect_left(first, n)
        if size:
            pick = lambda: births[rng.randrange(size)][1]
            lo, hi = sorted((rng.randrange(n + 1), rng.randrange(n + 1)))
            out.extend((("name", e, pick(), 0, n, False), ("name", e, pick(), lo, hi, bool(e % 2)),
                        ("name", e, rng.choice(hot), 0, n, True), ("name", e, missing, lo, hi, False)))
            if size < len(first):
                out.append(("name", e, births[rng.randrange(size, len(first))][1], 0, n, True))
        out.append(("position", e, rng.randrange(n)))
        old = rng.randrange(e + 1)
        out.append(("consistency", e, dates[old - 1] if old else 0))
    if hot:
        out.append(("name", len(dates) - 1, rng.choice(hot[:4]), 0, dates[-1], False))
    return out


def posting_weights(plan, ids, grain):
    gates, _ = posting_costs(grain)
    return [1 + (gates(plan.counts[i - plan.branch_rows]) if i >= plan.branch_rows else 0) for i in ids]


def replay(folder, tasks, dates, old_maps, rows, raw, plan, mplan, ids, posts, *, capture, posting_plan=None):
    raw_base = [0] * len(plan.values)
    map_base = [0] * len(ids)
    post_base = [] if posting_plan is None else [0] * len(posting_plan.children)
    back = {v: u for u, v in enumerate(ids)}
    numbers = Counter()
    answer = sha256()
    fresh = calls = fixed = 0
    post_grain = None
    old_leaf, old_join = TreeHash.leaf, TreeHash.join

    def leaf(v):
        nonlocal calls
        calls += 1
        return old_leaf(v)

    def join(a, b):
        nonlocal calls
        calls += 1
        return old_join(a, b)

    with Native(folder) as db, ExitStack() as stack:
        require(db.common.authority()[-1] == dates, "wrong historical window calendar")
        post_grain = db.common.grain
        epoch = 0
        sources, siblings = [], []
        if capture:
            def lookup_raw(start, width):
                v = coded(plan, epoch, start, width)
                sources.append((start, width, v))
                return plan.values[v]

            def lookup_map(physical):
                siblings.append(back[physical])
                return mplan.hashes[physical]
            lookup_raw.cache_clear = lambda: None
            stack.enter_context(patch.object(db.common, "raw_root", lookup_raw))
            stack.enter_context(patch.object(db.index, "_hash", lookup_map))
            if posting_plan is not None:
                original_post = db.common.post_root
                @lru_cache(maxsize=256)
                def lookup_post(slot, first, width):
                    nonlocal calls
                    v = posting_plan.node(slot-1, first, width)
                    post_base[v] += 1
                    before = calls
                    value = original_post(slot, first, width)
                    calls = before
                    return value
                stack.enter_context(patch.object(db.common, "post_root", lookup_post))
        stack.enter_context(patch.object(TreeHash, "leaf", staticmethod(leaf)))
        stack.enter_context(patch.object(TreeHash, "join", staticmethod(join)))
        for task in tasks:
            kind, epoch, *args = task
            n, root = dates[epoch], plan.roots[epoch]
            db.common.begin_query()
            db.held_map_root = old_maps[epoch + 1]
            sources.clear()
            siblings.clear()
            before = calls
            if kind == "name":
                key, lo, hi, latest = args
                packet = db.proof(epoch + 1, n, root, [args])
                cost = calls - before + db.index.hash_calls
                result = native_verify(old_maps[epoch + 1], n, root, [args], packet)[0]
                seq = posts.get(key, [])
                hits = seq[bisect_left(seq, lo):bisect_left(seq, hi)]
                if latest:
                    hits = hits[-1:]
                require([p for p, _ in result] == list(hits) and all(rows[p] == v for p, v in result),
                        "held-root verifier or independent raw record set disagrees")
                numbers["returned_records"] += len(result)
                numbers["name_absent_or_empty"] += not result
                numbers["latest"] += latest
            else:
                (index,) = args
                cut = SimpleNamespace(n=n, root=root, subroot=db.common.raw_root)
                if kind == "position":
                    packet = [db.common.raw(index), inclusion_path(cut, index)]
                    cost = calls - before
                    verify_inclusion(n, index, TreeHash.leaf(packet[0]), root, tuple(packet[1]))
                    require(packet[0] == rows[index], "wrong original position")
                else:
                    packet = consistency_path(cut, index)
                    cost = calls - before
                    verify_consistency(index, n, raw.at(index).root, root, packet)
            if capture:
                require(len(set(siblings)) == len(siblings), "single native map path has repeated operands")
                prior = 0
                for a, w, v in sorted(sources):
                    require(prior <= a, "overlapping native raw inputs in one cold request")
                    prior = a + w
                    raw_base[v] += 1
                for v in siblings:
                    map_base[v] += 1
                fixed += cost
            fresh += cost
            wire = encode(packet)
            numbers[kind] += 1
            numbers["output_bytes"] += len(wire)
            answer.update(sha256(wire).digest())
    return dict(fixed=fixed, actual=fresh, raw_base=raw_base, map_base=map_base, post_base=post_base,
                inventory=dict(numbers), output=answer.hexdigest(), grain=post_grain)
