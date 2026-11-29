"""Shrink a verified exception archive while keeping a strict full-population hashing advantage."""

import argparse
from copy import copy
from fractions import Fraction
from heapq import heapify, heappop, heappush
import json
import os
from pathlib import Path

from backward_radix_store import Common
from bench_matched_fixed_grain import LayoutSize, materialize, physical_bytes
from bench_regular_posting_exceptions import Experiment, side_bytes
from bench_selectable_posting_archive import stored
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from external_prefix_caps import encode
from packed_digit_runs import require
from raw_priced_runs import width
from regular_posting_exceptions import FILENAME, extra_size, write


def archive_sizes(path):
    files = {f.name: f.stat().st_size for f in path.iterdir() if f.is_file()}
    total = physical_bytes(path)
    require(sum(files.values()) == total, 'unexpected nested physical files in this archive')
    controls = sum(files.get(f, 0) for f in ('cache', 'raw-runs', 'raw-suffix', FILENAME))
    return dict(total=total, all_nonraw=total-files['raw'], changeable=controls,
                auxiliary_hash_files=controls+files['post-perfect'], files=files)


class RemovalPrices:
    def __init__(self, study, chosen):
        self.study = study
        side, self.extras = study.split(chosen)
        self.layout = LayoutSize(study.p.plan, side)
        self.post_price = extra_size(study.total, 2)-extra_size(study.total, 1)

    def size(self):
        return self.study.constant+side_bytes(self.layout)+extra_size(self.study.total, len(self.extras))

    def map_price(self):
        d = self.layout.directory
        return 32+len(encode(32*d))-len(encode(32*(d-1))) if d else 0

    def price(self, u):
        if u in self.extras:
            return self.post_price
        study, lay = self.study, self.layout
        if u >= study.at.map_offset:
            return self.map_price()
        if u >= study.p.plan.perfect_count:
            return 48
        change = sum(v in lay.chosen for v in lay.neighbors(u))-1
        before, after = width(lay.complete), width(lay.complete-1)
        return 32-change*(lay.coordinate+after)+lay.runs*(before-after)

    def remove(self, u):
        study, lay = self.study, self.layout
        if u in self.extras:
            self.extras.remove(u)
            return (), False
        lay.chosen.remove(study.old_side(u))
        if u >= study.at.map_offset:
            before = self.map_price()
            lay.directory -= 1
            return (), before != self.map_price()
        if u >= study.p.plan.perfect_count:
            return (), False
        adjacent = lay.neighbors(u)
        lay.runs += sum(v in lay.chosen for v in adjacent)-1
        c = lay.complete
        lay.complete -= 1
        return adjacent, width(c) != width(max(0, c-2))


def deletion_chain(study, start, allowance, mode):
    graph = study.graph
    kept = set(start)
    held = kept | study.paid
    prices = RemovalPrices(study, kept)
    wanted = kept-study.p.guard
    if mode == 'fixed-exceptions':
        wanted -= prices.extras
    need, work = graph.factors(held)
    versions = dict.fromkeys(wanted, 0)
    def entry(u):
        price = 1 if mode == 'per-word' else prices.price(u)
        return Fraction(need[u]*work[u], price), u, versions[u]
    def queue_all():
        queue = [entry(u) for u in wanted]
        heapify(queue)
        return queue
    queue = queue_all()
    loss = 0
    used = prices.size()
    # Record two points from this population-only chain before replaying either panel.
    half = None
    while queue:
        old, u, version = heappop(queue)
        if u not in wanted or version != versions[u]:
            continue
        delta = need[u]*work[u]
        if loss+delta > allowance or (u in prices.extras and len(prices.extras) == 1):
            wanted.remove(u)
            continue
        now = entry(u)
        if now[0] != old:
            require(now[0] >= old, 'a physical deletion price changed without updating its heap entry')
            heappush(queue, now)
            continue
        if half is None and 2*(loss+delta)>allowance:
            half = (kept.copy(), used, loss)
        before = prices.price(u)
        wanted.remove(u)
        kept.remove(u)
        held.remove(u)
        adjacent, rebuild = prices.remove(u)
        used -= before
        loss += delta
        for edges, field, increment in ((graph.parents, work, work[u]), (graph.child, need, need[u])):
            if increment:
                pending = list(edges[u])
                while pending:
                    v = pending.pop()
                    field[v] += increment
                    if v not in held:
                        pending.extend(edges[v])
        if mode != 'per-word':
            if rebuild:
                queue = queue_all()
            else:
                for v in adjacent:
                    if v in wanted:
                        versions[v] += 1
                        heappush(queue, entry(v))
    require(used == prices.size() and study.p.guard <= kept and
            graph.cost(held)-graph.cost(study.paid | start) == loss, 'incorrect incremental space or hash loss')
    return {'strict': (kept, used, loss), 'half-gain': half or (kept, used, loss)}


def run(case, core):
    if core is not None:
        os.sched_setaffinity(0, {core})
    study = Experiment(case)
    p = study.p
    prior = json.loads((study.folder/'verified-best.json').read_bytes())
    path = Path(prior['archive'])
    folder = study.folder/'space-tradeoff'
    initial = stored(path, RAW/case, p.plan, p.mplan, p.ids, study.post, study.at)
    origin = study.mean(initial)
    base = Fraction(study.regular['upper'])
    diff = (base-origin)*p.scale
    require(origin == Fraction(prior['upper']) and diff.denominator == 1 and diff >= 1 and
            RemovalPrices(study, initial).size() == physical_bytes(path) == prior['physical_bytes'],
            'the verified seed must have strictly positive integral population headroom')
    baseline = archive_sizes(study.source)
    winners = {}
    traces = {}
    for mode in ('per-byte', 'fixed-exceptions', 'per-word'):
        points = deletion_chain(study, initial, int(diff)-1, mode)
        for name, (kept, size, loss) in points.items():
            mean = origin+Fraction(loss, p.scale)
            require(mean < base and Fraction(0) <= mean-origin and
                    (name != 'half-gain' or 2*(base-mean) >= base-origin), 'invalid certified population point')
            traces.setdefault(name, {})[mode] = dict(physical_bytes=size, upper=str(mean), mean=float(mean))
            if name not in winners or (size, mean) < winners[name][:2]:
                winners[name] = (size, mean, kept, mode)

    results = {}
    for name, (size, expected, kept, mode) in winners.items():
        archive = folder/('cut-'+name)
        side, extras = study.split(kept)
        alternate = copy(p)
        alternate.source, alternate.destination = study.source, archive
        materialize(alternate, side)
        with Common(study.source, meter=False) as original:
            labels = [study.post.label(u-study.at.post_offset) for u in sorted(extras)]
            write(archive, original, labels)
        physical = archive_sizes(archive)
        require(base > expected == study.mean(kept) and physical['total'] == size and
                baseline['total']-size >= 32 and p.guard <= kept and
                stored(archive, RAW/case, p.plan, p.mplan, p.ids, study.post, study.at) == kept,
                'the reopened archive must preserve the RAW floor and save both bytes and expected hashes')
        unchanged = set(baseline['files'])-{'cache','raw-runs','raw-suffix'}
        require(all(os.path.samefile(study.source/f, archive/f) for f in unchanged),
                'regular posting, authority, shared metadata or raw bytes changed')
        record = dict(case=case, archive=str(archive), physical_bytes=size, upper=str(expected), mean=float(expected),
                      fallback_direct=False, six_role_hash_savings=str(base-expected), physical=physical,
                      saved_bytes=baseline['total']-size, mode=mode, exceptions=len(extras),
                      raw_words=sum(u<study.at.post_offset for u in kept), guard_words=len(p.guard),
                      map_words=sum(u>=study.at.map_offset for u in kept), unchanged_files=sorted(unchanged))
        require(all(baseline[field]-physical[field] == record['saved_bytes'] for field in
                    ('all_nonraw','changeable','auxiliary_hash_files')), 'auxiliary-byte comparison differs')
        record['verified'] = study.verify(record)
        for numbers in record['verified'].values():
            numbers['signed_hash_savings'] = numbers['baseline_hashes']-numbers['hashes']
        save_report(folder/(name+'.json'), record)
        results[name] = record
        print(case, name, size, record['saved_bytes'], float(base-expected),
              {label: value['signed_hash_savings'] for label, value in record['verified'].items()}, flush=True)
    report = dict(results['strict'], baseline=baseline, base_upper=str(base),
                  baseline_path=str(study.source), seed_path=str(path), seed_physical_bytes=prior['physical_bytes'],
                  seed_upper=str(origin), grain=study.grain, traces=traces, half_gain=results['half-gain'])
    save_report(folder/'verified.json', report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=('sabre','argon','go49152','go'))
    parser.add_argument('--core', type=int)
    args = parser.parse_args()
    run(args.case, args.core)
