"""Exact width-policy and original-root tree-cache component checks.

Run: python3 -m research.geometric_history.check_width_adaptation
Optionally pass --source-dir PATH to the frozen uniform-radix helper package.

The default uses a literal window oracle. The optional integration uses the
existing helper, still with a VIRTUAL cache calendar. This is not the full raw
controller, a probability proof, a signature/PQ implementation, or a benchmark.
Python integers check finite equations; they do not implement a word-RAM.
"""

import argparse
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
import json
import random
import sys

from .check_publication_anchors import (
    Occurrence, Opening, Sequence, build_sequence, digest, must_reject,
    open_sequence, verify_opening,
)


CONTEXT = "width-adaptive-cache-component-v1"


def ceil_log2(value):
    if value < 1:
        raise ValueError("positive argument required")
    return (value - 1).bit_length()


def source_budgets(height):
    payload = hops = 0
    for ell in range(1, height.bit_length() + 1):
        digit = max(1, ell.bit_length() - 1)
        count = (ell + digit - 1) // digit
        hops = max(hops, count)
        payload = max(payload, count * ((1 << digit) - 1))
    return payload, hops


@dataclass(frozen=True)
class Policy:
    height: int
    width: int
    allowance: int
    effective: int
    batch: int
    fingerprint_bits: int

    @property
    def exact(self):
        return self.fingerprint_bits == self.height


def policy(height, base_width, certificate_allowance):
    if height < 2 or base_width < 256 or certificate_allowance < 1:
        raise ValueError("outside the finite profile interface")
    width = max(base_width, 2 * (height + 1))
    payload, hops = source_budgets(height)
    allowance = max(certificate_allowance, payload, hops,
                    16 * ceil_log2(height + 2))
    effective = min(height, allowance)
    upper = min(height, width // effective)

    def fits(batch):
        bits = min(height, allowance + ceil_log2(6 * batch))
        return 3 * batch * (bits + 1) <= 4 * width

    lower = 2
    assert upper >= lower and fits(lower)
    while lower < upper:
        middle = (lower + upper + 1) // 2
        if fits(middle):
            lower = middle
        else:
            upper = middle - 1
    return Policy(height, width, allowance, effective, lower,
                  min(height, allowance + ceil_log2(6 * lower)))


def cache_window(height, constant=128):
    if height < 2 or constant < 1:
        raise ValueError("invalid cache profile")
    start = constant * (1 << (2 * height))
    return start, 4 * start


def check_policy():
    counts = Counter()
    heights = list(range(2, 385)) + [511, 512, 1023, 4096, 65536]
    for height in heights:
        for certificate in (1, 8, 37, 200, max(1, height // 3), height, 2 * height):
            for base in sorted({256, max(256, height), max(256, 7 * height),
                                max(256, height * height), max(256, height ** 3)}):
                p = policy(height, base, certificate)
                h, w, c, b, r = (p.height, p.width, p.effective, p.batch,
                                  p.fingerprint_bits)
                z, hops = source_budgets(h)
                assert 2 <= b <= h and b * c <= w
                assert c <= r <= 2 * c and 3 * b * (r + 1) <= 4 * w
                # Rational min(h,w/c), without rounding it to an integer.
                assert 4 * b * c >= min(h * c, w)
                assert z <= c and hops <= c and ceil_log2(b + 1) <= c
                # Sufficient per-row bit coefficients, with denominators paid.
                assert h * w <= 4 * b * (w + h * c)
                assert h * h <= 4 * b * (w + h * c)
                assert h * r <= 2 * h * c
                if p.exact:
                    counts['exact_profiles'] += 1
                else:
                    # Equivalent exponent test avoids allocating 2**allowance.
                    assert p.allowance >= ceil_log2(18 * b * b)
                    assert (1 << r) >= 108 * b ** 3
                    counts['hashed_profiles'] += 1
                if h <= 64:
                    legal = [i for i in range(2, min(h, w // c) + 1)
                             if 3 * i * (min(h, p.allowance + ceil_log2(6 * i)) + 1)
                             <= 4 * w]
                    assert b == max(legal)
                    counts['exhaustive_maximal_fit'] += 1
                # Recent/unfinished cache ages: scalar routing and sorting fit.
                current_height = 2 * h + 12
                current_width = max(base, 2 * (current_height + 1))
                address_width = current_height + 2
                scalar = b * (hops + ceil_log2(b + 1))
                assert scalar <= 2 * w
                assert scalar * address_width <= 20 * h * current_width
                counts['profiles'] += 1

    # Accounting witnesses only: the uncached scalar upper envelope grows
    # relative to h*tau at arbitrarily old ages. No execution lower bound.
    witnesses = []
    for exponent in (16, 32, 64, 128):
        h = 1 << exponent
        p = policy(h, h * h, 1)
        _, hops = source_budgets(h)
        assert p.batch == h
        current_height = h * h
        current_width = max(h * h, 2 * (current_height + 1))
        tau_floor = (current_width + current_height - 1) // current_height
        witnesses.append(dict(height_exponent=exponent, route_budget=hops,
                              normalized_scalar_numerator=p.batch * hops,
                              old_query_denominator=h * tau_floor))
    assert witnesses[-1]['route_budget'] > witnesses[0]['route_budget']
    return dict(counts=counts, uncached_ledger_witnesses=witnesses)


def check_calendar():
    counts = Counter()
    for c0, constant in ((1, 1), (7, 128), (31, 32), (1000, 1000)):
        fields = work = 0
        for h in range(2, 513):
            start, end = cache_window(h, constant)
            objects = c0 * (1 << h) * h * h
            assert h * h <= 1 << (h + 1)
            assert h ** 3 <= 4 * (1 << h)
            assert objects <= end - start
            assert cache_window(h + 1, constant)[0] == end
            # A tree and sorted lookup array use at most 6h+4 fixture fields.
            fields += objects * (6 * h + 4)
            work += objects * h
            assert fields * constant <= 64 * c0 * start
            assert work * constant <= 6 * c0 * start
            # A stopped job remains a recent profile even at its last tick.
            assert (end - 1).bit_length() <= 2 * h + (4 * constant).bit_length()
            counts['profile_calendar_bounds'] += 1
    return counts


@dataclass(frozen=True)
class Descriptor:
    handle: int
    height: int
    lo: int
    span: int
    rank: int
    count: int
    source_root: str
    root: str
    top_start: int | None = None

    def context(self):
        return digest(CONTEXT, 'buffer-context', self.handle, self.height,
                      self.lo, self.span, self.rank, self.count,
                      self.source_root, self.top_start)


@dataclass(frozen=True)
class CachedTree:
    tree: Sequence | None
    ordered: tuple[tuple[int, int], ...]


def prepare_tree(descriptor, chronological):
    d = descriptor
    if len(chronological) != d.count:
        raise ValueError("wrong source window length")
    if any(not d.lo <= slot < d.lo + d.span or not 0 <= row < 1 << d.height
           for slot, row in chronological):
        raise ValueError("row outside original descriptor")
    if any(left[1] >= right[1] for left, right in zip(chronological, chronological[1:])):
        raise ValueError("nonchronological window")
    if d.top_start is not None and any(row != d.top_start + i
                                      for i, (_, row) in enumerate(chronological)):
        raise ValueError("wrong original top prefix")
    ordered = tuple(sorted(chronological))
    rows = [Occurrence(row, slot, 0, 0) for slot, row in ordered]
    tree = build_sequence(d.context(), rows) if rows else None
    return CachedTree(tree, ordered)


def tree_root(descriptor, cached):
    return cached.tree.root if cached.tree else digest(descriptor.context(), 'empty-buffer')


@dataclass(frozen=True)
class Bracket:
    before: Opening | None
    after: Opening | None


def prove_bracket(descriptor, cached, query):
    rank = bisect_right(cached.ordered, (query, 1 << descriptor.height))
    before = open_sequence(cached.tree, rank - 1) if rank else None
    after = open_sequence(cached.tree, rank) if rank < descriptor.count else None
    return Bracket(before, after)


def verify_bracket(d, query, proof):
    if not d.lo <= query < d.lo + d.span:
        raise ValueError("query outside lane")
    if not d.count:
        if proof.before is not None or proof.after is not None:
            raise ValueError("nonempty proof of an empty buffer")
        if d.root != digest(d.context(), 'empty-buffer'):
            raise ValueError("wrong empty root")
        return None

    def checked(opening):
        row = verify_opening(d.context(), d.root, d.count, opening)
        if not d.lo <= row.key < d.lo + d.span or not 0 <= row.position < 1 << d.height:
            raise ValueError("opening outside original descriptor")
        return row

    if proof.before is None:
        if proof.after is None or proof.after.rank != 0:
            raise ValueError("missing first rank")
        if checked(proof.after).key <= query:
            raise ValueError("incorrect lower boundary")
        return None
    before = checked(proof.before)
    if before.key > query:
        raise ValueError("incorrect predecessor")
    if proof.after is None:
        if proof.before.rank != d.count - 1:
            raise ValueError("missing successor")
    else:
        if proof.after.rank != proof.before.rank + 1:
            raise ValueError("nonadjacent ranks")
        if checked(proof.after).key <= query:
            raise ValueError("successor does not exhaust queried slot")
    return before.position if before.key == query else None


class CacheJob:
    def __init__(self, height, descriptors, loader, constant=128):
        # Retain an existing per-profile registry; no bulk copying at start.
        self.height, self.descriptors, self.loader = height, descriptors, loader
        self.start, self.deadline = cache_window(height, constant)
        self.index = 0
        self.last_tick = self.start - 1
        self.cache = {}

    @property
    def complete(self):
        return self.index == len(self.descriptors)

    def service(self, current):
        if not self.start <= current < self.deadline or current <= self.last_tick:
            raise ValueError("cache service outside its single-object tick")
        if self.complete:
            return False
        d = self.descriptors[self.index]
        if d.height != self.height or d.context() in self.cache:
            raise ValueError("invalid profile registry")
        cached = prepare_tree(d, self.loader(d))
        if tree_root(d, cached) != d.root:
            raise ValueError("materialization changed the original root")
        self.cache[d.context()] = cached
        self.index += 1
        self.last_tick = current
        return True

    def query(self, current, d, slot):
        if current >= self.deadline:
            if not self.complete:
                raise ValueError("missing completed cache at deadline")
            cached = self.cache[d.context()]
        else:
            cached = prepare_tree(d, self.loader(d))
        proof = prove_bracket(d, cached, slot)
        return verify_bracket(d, slot, proof), proof


def check_cache(source_dir=None):
    rng = random.Random(581991)
    counts = Counter()
    rows = [rng.randrange(min(i + 1, 113)) for i in range(1536)]
    helper = frozen = None
    if source_dir is not None:
        sys.path.insert(0, str(source_dir.resolve()))
        from succinct_source.batch_select import BatchFrozen, BatchOnline
        helper = BatchOnline(0, 2)
        for slot in rows:
            helper.append(slot)
        frozen = BatchFrozen(helper.export())
        assert frozen.p == 0 and frozen.q == 2

    descriptors, literal, groups = [], {}, {}
    for h in range(3, 10):
        limit = 1 << h
        source_root = digest(CONTEXT, 'fixture-original-source', h, rows[:limit])
        profiles = []

        def capture(lo, span, rank, positions, top=None):
            pairs = [(rows[i], i) for i in positions]
            d = Descriptor(len(descriptors), h, lo, span, rank, len(pairs),
                           source_root, '', top)
            d = replace(d, root=tree_root(d, prepare_tree(d, pairs)))
            descriptors.append(d)
            profiles.append(d)
            literal[d.context()] = pairs

        for _ in range(48):
            span = 1 << rng.randrange(h + 1)
            lo = rng.randrange(limit // span) * span
            candidates = [i for i in range(limit) if lo <= rows[i] < lo + span]
            rank = rng.randrange(len(candidates) + 1)
            count = min(rng.randrange(3 * h + 1), len(candidates) - rank)
            capture(lo, span, rank, candidates[rank:rank + count])
        # Include deliberate empty and repeated-slot top prefixes.
        activation = limit // 3
        for end in range(activation, min(limit, activation + 40)):
            start = activation + ((end - activation) // h) * h
            capture(0, limit, 0, list(range(start, end)), start)
        groups[h] = tuple(profiles)

    available = True

    def loader(d):
        if not available:
            raise AssertionError("source accessed after cache completion")
        if d.top_start is not None:
            positions = list(range(d.top_start, d.top_start + d.count))
            counts['top_prefix_loads'] += 1
        elif frozen is not None:
            positions, trace = frozen.window(d.lo, d.span, d.rank, d.count, 1 << d.height)
            assert trace['emitted'] == len(positions)
            counts['uniform_source_windows'] += 1
        else:
            candidates = [i for i in range(1 << d.height)
                          if d.lo <= rows[i] < d.lo + d.span]
            positions = candidates[d.rank:d.rank + d.count]
            counts['literal_source_windows'] += 1
        pairs = [(rows[i], i) for i in positions]
        assert pairs == literal[d.context()]
        return pairs

    jobs = []
    original_roots = {d.context(): d.root for d in descriptors}
    for h, items in groups.items():
        job = CacheJob(h, items, loader)
        jobs.append(job)
        must_reject(job.service, job.start - 1)
        must_reject(job.query, job.deadline, items[0], items[0].lo)
        counts['incomplete_deadlines_rejected'] += 1
        # Stop before service, and again after each partial prefix of the job.
        for i, d in enumerate(items):
            slot = d.lo + rng.randrange(d.span)
            expected = max((row for key, row in literal[d.context()] if key == slot),
                           default=None)
            value, _ = job.query(job.deadline - 1, d, slot)
            assert value == expected
            counts['stopped_recent_queries'] += 1
            assert job.service(job.start + i)
            assert job.index == i + 1
            must_reject(job.service, job.start + i)
            counts['one_object_tick_checks'] += 1
        assert job.complete and not job.service(job.start + len(items))

    # Failed materialization must neither install data nor advance the cursor.
    d = next(d for d in descriptors if d.count)
    wrong = replace(d, root='0' * 64)
    broken = CacheJob(d.height, (wrong,), loader)
    must_reject(broken.service, broken.start)
    assert broken.index == 0 and not broken.cache and broken.last_tick == broken.start - 1
    counts['failed_materializations_unpublished'] += 1

    available = False

    def forbidden(*args, **kwargs):
        raise AssertionError("source or builder used by an aged query")

    if frozen is not None:
        frozen.window = forbidden
    for job in jobs:
        job.loader = job.service = forbidden
        for d in job.descriptors:
            assert d.root == original_roots[d.context()]
            queries = {d.lo, d.lo + d.span - 1, d.lo + rng.randrange(d.span)}
            queries.update(slot for slot, _ in literal[d.context()])
            for slot in sorted(queries):
                value, proof = job.query(job.deadline + 1, d, slot)
                expected = max((row for key, row in literal[d.context()] if key == slot),
                               default=None)
                assert value == expected
                counts['aged_original_root_queries'] += 1
                for changed in (replace(d, root='0' * 64),
                                replace(d, handle=d.handle + 100000),
                                replace(d, count=d.count + 1)):
                    must_reject(verify_bracket, changed, slot, proof)
                    counts['root_context_count_rejections'] += 1
                for label in ('before', 'after'):
                    opening = getattr(proof, label)
                    if opening is None:
                        continue
                    bad_row = replace(opening.row, value=opening.row.value ^ 1)
                    altered = replace(proof, **{label: replace(opening, row=bad_row)})
                    must_reject(verify_bracket, d, slot, altered)
                    counts['altered_leaf_rejections'] += 1
                if proof.before and proof.after:
                    altered = replace(proof, after=replace(proof.after, rank=proof.before.rank))
                    must_reject(verify_bracket, d, slot, altered)
                    counts['nonadjacent_rank_rejections'] += 1
            counts['cached_original_roots_unchanged'] += 1
    return dict(counts=counts, source_rows=len(rows), profiles=len(jobs),
                body_and_top_descriptors=len(descriptors),
                uniform_helper_used=source_dir is not None,
                source_and_builder_disabled_for_aged_queries=True,
                virtual_calendar=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path)
    args = parser.parse_args()
    result = dict(policy=check_policy(), calendar=check_calendar(),
                  cache=check_cache(args.source_dir),
                  full_raw_controller=False, signatures_implemented=False,
                  probability_theorem_tested=False, performance_experiments=0)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
