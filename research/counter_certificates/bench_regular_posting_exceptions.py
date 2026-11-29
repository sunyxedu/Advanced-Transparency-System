"""Fit sparse exceptions above the verified, fully tuned regular posting file."""

import argparse
from copy import copy
from fractions import Fraction
import json
import os
from pathlib import Path

from backward_radix_store import Common
from bench_all_key_window_archive import law_sample
from bench_matched_fixed_grain import LayoutSize, fixed_problem, materialize, physical_bytes, restored
from bench_selectable_posting_archive import stored
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from external_prefix_caps import encode
from native_point_cache_gain import native_graph
from native_selectable_posting import PostingPlan, native_map_post_roots, selectable_jobs, target_posting_monotone
from native_storage_evictions import reduce_bytes
from native_window_workload import questions, replay
from packed_digit_runs import require
from raw_priced_runs import width
from regular_posting_exceptions import FILENAME, extra_size, write
from selected_posting_store import address


def side_bytes(layout):
    directory = 32 * layout.directory
    fringe = len(layout.chosen) - layout.complete - layout.directory
    return (32 * layout.complete + 48 * fringe + layout.runs * (layout.coordinate + width(layout.complete)) +
            directory + len(encode(directory)))


class Experiment:
    def __init__(self, case):
        self.p = p = fixed_problem(case)
        self.folder = p.folder.parent / 'regular-exceptions'
        self.regular = json.loads((p.folder / 'tuned-grains' / 'all-refined-best.json').read_bytes())
        self.source = Path(self.regular['archive'])
        self.grain = self.regular['grain']
        self.post = post = PostingPlan(p.dates, p.posts)
        rates = target_posting_monotone(post, p.families)
        links = native_map_post_roots(post, p.mplan, p.ids)
        edges, _, _, ids = native_graph(p.mplan)
        nraw = len(p.plan.values)
        require(ids == p.ids and not (self.source / FILENAME).exists() and
                not (self.source / 'post-select').exists(), 'expected the verified ordinary address space')
        self.graph, self.at = selectable_jobs(
            p.graph.child[:nraw], p.graph.base[:nraw], post, [p.key_factor * r for r in rates],
            edges, p.graph.base[nraw:], links, denominator=p.graph.denominator, nroots=p.graph.nroots)
        at = self.at
        self.paid = p.paid | {at.dummy} | {at.post_offset + i for i in post.original_grain(self.grain)}
        self.total = sum(map(len, post.positions))
        self.side_ids = [*range(nraw), *range(at.map_offset, len(self.graph.child))]
        side = copy(p)
        side.destination = self.source
        initial = restored(side)
        self.initial = {u if u < nraw else at.map_offset + u - nraw for u in initial}
        self.minimum = 32 - 2 * width(p.plan.n) - width(p.plan.perfect_count)
        self.anchor = physical_bytes(self.source)
        self.constant = self.anchor - side_bytes(LayoutSize(p.plan, initial))
        require(self.anchor == self.regular['physical_bytes'] <= p.ceiling and
                self.mean(self.initial) == Fraction(self.regular['upper']) and p.guard <= self.initial and
                len(self.paid - (p.paid | {at.dummy})) * 32 == (self.source / 'post-perfect').stat().st_size,
                'the opened stock two-domain and joint objectives or retained words differ')

    def mean(self, kept):
        return Fraction(self.p.fixed_outer * self.p.key_factor + self.graph.cost(self.paid | kept), self.p.scale)

    def old_side(self, u):
        return u if u < self.at.post_offset else u - self.at.map_offset + self.at.post_offset

    def split(self, kept):
        at = self.at
        extras = {u for u in kept if at.post_offset <= u < at.dummy}
        return {self.old_side(u) for u in kept - extras}, extras

    def reclaim(self, u):
        if u < self.p.plan.perfect_count:
            return self.minimum
        return 48 if u < self.at.post_offset else 32

    def refill(self, kept):
        p = self.p
        sides, extras = self.split(kept)
        layout = LayoutSize(p.plan, sides)
        size = self.constant + side_bytes(layout) + extra_size(self.total, len(extras))
        slack = p.ceiling - size
        require(slack >= 0, 'candidate exceeds the hard byte ceiling after conservative evictions')
        if slack >= self.minimum:
            order, _, _ = self.graph.greedy(slack // self.minimum + 1, pinned=self.paid | kept, eligible=self.side_ids)
            for u in order:
                old = self.old_side(u)
                price, change = layout.price(old)
                if price <= slack:
                    layout.add(old, change)
                    kept.add(u)
                    slack -= price
                if slack < self.minimum:
                    break
        while slack >= self.minimum:
            need, work = self.graph.factors(self.paid | kept)
            best = None
            for u in self.side_ids:
                if u in self.paid or u in kept or not need[u]:
                    continue
                price, change = layout.price(self.old_side(u))
                if price <= slack:
                    candidate = need[u] * work[u], -u, price, change
                    if best is None or candidate > best:
                        best = candidate
            if best is None:
                break
            _, minus, price, change = best
            kept.add(-minus)
            layout.add(self.old_side(-minus), change)
            slack -= price
        return p.ceiling - slack

    def place(self, counts):
        at, p = self.at, self.p
        require(all(n > 0 for n in counts), 'exception counts must be positive')
        order, gains, _ = self.graph.greedy(max(counts, default=0), pinned=self.paid | self.initial,
                                            eligible=range(at.post_offset, at.dummy))
        positive = sum(g > 0 for g in gains)
        available = sum(self.reclaim(u) for u in self.initial - p.guard)
        origin = self.mean(self.initial)
        best, size, mean = self.initial, self.anchor, origin
        trials = []
        for count in sorted(set(min(n, positive) for n in counts) - {0}):
            extras = set(order[:count])
            need_bytes = max(0, self.anchor + extra_size(self.total, count) - p.ceiling)
            if need_bytes > available:
                continue
            kept, _ = reduce_bytes(self.graph, self.initial | extras, self.paid, p.guard | extras,
                                   need_bytes, self.reclaim)
            used = self.refill(kept)
            value = self.mean(kept)
            trials.append(dict(count=count, bytes=used, upper=str(value), mean=float(value)))
            print(p.case, 'trial', count, used, float(value), flush=True)
            if (value, used) < (mean, size):
                best, size, mean = kept, used, value

        side, extras = self.split(best)
        path = self.source
        if extras:
            path = self.folder / 'cut-regular-extra'
            alternate = copy(p)
            alternate.source, alternate.destination = self.source, path
            materialize(alternate, side)
            labels = [self.post.label(u - at.post_offset) for u in sorted(extras)]
            with Common(self.source, meter=False) as original:
                used = write(path, original, labels)
                require(used == extra_size(self.total, len(extras)), 'wrong positive exception file extent')
                with Common(path, meter=False) as db:
                    require(db.grain == original.grain == self.grain, 'wrong base grain')
                    for slot, start, w in labels:
                        location = address(self.total, db.meta.number('position_starts', slot), start, w)
                        offset = db.post_backend.begin + 32 * db.post_backend.words[location]
                        require(db.post_backend.file.take(offset, 32) == original.post_root(slot, start, w),
                                'an exception was not the native digest at its archive address')
            require(stored(path, RAW/p.case, p.plan, p.mplan, p.ids, self.post, at) == best and
                    all(os.path.samefile(self.source / f, path / f) for f in ('post-perfect', 'data-index', 'authority')),
                    'the stored placement differs from the planned original native words')
        require(p.guard <= best and physical_bytes(path) == size <= p.ceiling and mean <= origin,
                'the reopened physical winner has a different budget, guard or objective')
        return dict(case=p.case, archive=str(path), physical_bytes=size, upper=str(mean), mean=float(mean),
                    ceiling=p.ceiling, slack=p.ceiling-size, baseline_archive=str(self.source),
                    baseline_physical_bytes=self.anchor, baseline_upper=str(origin), baseline_mean=float(origin),
                    fallback_direct=not extras, grain=self.grain, exceptions=len(extras),
                    extra_bytes=extra_size(self.total, len(extras)), raw_words=sum(u < at.post_offset for u in best),
                    map_words=sum(u >= at.map_offset for u in best), guaranteed_raw_words=len(p.guard),
                    removed_regular_side_words=len(self.initial - best), added_regular_side_words=len(best - extras - self.initial),
                    trials=trials)

    def verify(self, record):
        p, path = self.p, Path(record['archive'])
        kept = (self.initial if record['fallback_direct'] else
                stored(path, RAW/p.case, p.plan, p.mplan, p.ids, self.post, self.at))
        require(self.mean(kept) == Fraction(record['upper']) and
                physical_bytes(path) == record['physical_bytes'] <= p.ceiling, 'reopened winning placement changed')
        trial_graph = copy(self.graph)
        result = {}
        for label, jobs in (('uniform-source-law', law_sample(p.dates, p.posts, p.families, 416503)),
                            ('held-out mixed', questions(p.dates, p.posts, 542993))):
            args = jobs, p.dates, p.pins, p.rows, p.raw, p.plan, p.mplan, p.ids, p.posts
            capture = replay(self.source, *args, capture=True, posting_plan=self.post)
            trial_graph.base = capture['raw_base'] + capture['post_base'] + [0] + capture['map_base']
            predicted = capture['fixed'] + trial_graph.cost(self.paid | kept)
            actual = replay(path, *args, capture=False)
            ordinary = self.regular['verified'][label]
            require(predicted == actual['actual'] and capture['output'] == actual['output'] == ordinary['proof_sha256']
                    and actual['inventory'] == ordinary['inventory'] and ordinary['hashes'] ==
                    capture['fixed'] + trial_graph.cost(self.paid | self.initial),
                    'cold reads, signed evidence, expected physical work or stock regular hashes differ')
            result[label] = dict(hashes=predicted, baseline_hashes=ordinary['hashes'], proof_sha256=actual['output'],
                                 inventory=actual['inventory'])
        return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=('sabre', 'argon', 'go49152', 'go'))
    parser.add_argument('--phase', choices=('all', 'place', 'verify'), default='all')
    parser.add_argument('--counts', type=int, nargs='+', default=(1, 4, 12, 32, 64, 128, 256))
    parser.add_argument('--core', type=int)
    args = parser.parse_args()
    if args.core is not None:
        os.sched_setaffinity(0, {args.core})
    study = Experiment(args.case)
    record_path = study.folder / 'plan-best.json'
    if args.phase != 'verify':
        report = study.place(args.counts)
        save_report(record_path, report)
        print(args.case, 'wrote', report['archive'], report['mean'], report['physical_bytes'], flush=True)
    if args.phase != 'place':
        report = json.loads(record_path.read_bytes())
        report['verified'] = study.verify(report)
        save_report(study.folder / 'verified-best.json', report)
        print(args.case, 'verified', {k: v['hashes'] for k, v in report['verified'].items()}, flush=True)
