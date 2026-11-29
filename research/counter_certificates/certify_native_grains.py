"""Enumerate every regular posting grain at a single whole-archive byte limit."""

import argparse
from collections import Counter
from contextlib import closing
from fractions import Fraction
import gzip
import json
import os

from all_key_posting_windows import posting_costs
from backward_radix_store import SHARED, _perfect_count
from bench_matched_fixed_grain import fixed_problem
from bench_native_point_cache_gain import FULL
from certify_fixed_grain_bytes import FIXED, limits
from check_matched_vindex_pages import save_report
from external_prefix_caps import encode
from native_selectable_posting import PostingPlan, target_posting_monotone
from packed_digit_runs import require
from vindex_dated_storage import _Sections


def index_bytes(original, lists, grain):
    """Reprice the native data index, including the width and CBOR offsets of every section."""
    words = sum(_perfect_count(f, grain) for f in lists)
    with closing(_Sections(original, (SHARED,), meter=False)) as source:
        config = source.config.copy()
        config[2] = grain
        end = len(SHARED)
        sections = {}
        for name, (_, nbytes, *meta) in sorted(source.tables.items(), key=lambda pair: pair[1][0]):
            if name == 'perfect_starts':
                meta = [len(lists)+1, words.bit_length()]
                nbytes = (meta[0] * meta[1] + 7)//8
            sections[name] = [end, nbytes, *meta]
            end += nbytes
        size = end + len(encode([config, sections])) + 4
    return size, words


def saved_duals(p):
    old = FIXED/p.name/'full-bound.gz'
    extra = p.folder/'refitted-bounds.json'
    files = [old]
    if extra.exists():
        replay = json.loads(extra.read_bytes())
        files.extend(p.folder/name for name in replay['certificates'])
    result = []
    for path in files:
        cert = json.loads(gzip.decompress(path.read_bytes()))
        result.append((cert['exact_relaxed_priced'], cert['price'], cert['denominator'], path.name))
    return result


def grain_screen(p):
    layout = p.destination
    limits8 = limits(layout, p.ceiling)
    index = layout/'data-index'
    with closing(_Sections(index, (SHARED,), meter=False)) as db:
        n = db.tables['position_starts'][2]
        offsets = [db.number('position_starts', i) for i in range(n)]
    lists = [b-a for a,b in zip(offsets, offsets[1:])]
    posting = PostingPlan(p.dates, p.posts)
    direct = target_posting_monotone(posting, p.families)
    by_width = Counter()
    for w, value in zip(posting.widths, direct, strict=True):
        if value:
            by_width[w] += value
    require(lists == [0, *map(len, posting.positions)], 'different indexed posting sequences')
    unchanged = limits8['common_bytes'] - (layout/'post-perfect').stat().st_size - index.stat().st_size
    duals = saved_duals(p)
    bound = Fraction(p.reference['upper'])
    ranked = {}
    # Once the grain exceeds the longest list the file is empty. Larger
    # encoded grains can only increase the config header, never the allowance.
    for h in range(max(lists).bit_length()+1):
        grain = 1 << h
        index_size, words = index_bytes(index, lists, grain)
        common = unchanged + 32*words + index_size
        budget = (p.ceiling-common)//32
        hashes, _ = posting_costs(grain)
        fixed = Fraction((p.fixed_outer + sum(v*hashes(w) for w,v in by_width.items()))*p.key_factor, p.scale)
        if grain == p.grain:
            require(fixed == Fraction(p.fixed, p.scale) and budget == limits8['free_locator_words']
                    and index.stat().st_size == index_size, 'regular-size accounting differs from on-disk control')
        lower, witness = fixed, 'outer and direct posting work'
        if grain >= p.grain and budget >= 0:
            # Coarsening the regular file can only raise every map leaf's
            # per-rebuild weight. The original-grain priced lower still holds.
            for value, price, denom, name in duals:
                trial = fixed + Fraction(value-price*budget, denom)
                if trial > lower:
                    lower, witness = trial, name
        ranked[grain] = dict(grain=grain, post_words=words, index_bytes=index_size,
                             free_locator_words=budget, common_bytes=common, fixed=str(fixed),
                             lower=str(lower), lower_mean=float(lower), witness=witness,
                             excluded=budget<0 or lower>bound)
    return lists, ranked


def run(case):
    p = fixed_problem(case)
    _, results = grain_screen(p)
    report = dict(case=case, ceiling=p.ceiling, selectable=p.reference['upper'], grains=results)
    save_report(p.folder/'grain-screen.json', report)
    print(case, [(g, x['free_locator_words'], round(x['lower_mean'], 3), x['excluded'])
                 for g,x in results.items()], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=FULL)
    parser.add_argument('--core', type=int)
    args = parser.parse_args()
    if args.core is not None:
        os.sched_setaffinity(0, {args.core})
    run(args.case)
