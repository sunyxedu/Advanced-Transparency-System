"""Compare joint literal rates with actual single-name packets at physically distinct placements."""

from bisect import bisect_right
from fractions import Fraction
from math import lcm
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from backward_radix_store import Common, write_source_files
from check_matched_vindex_pages import save_report
from external_prefix_caps import encode
from native_literal_distribution import LiteralBitProduct
from native_literal_distribution_check import literals
from native_literal_selectable import compile_literal_selectable
from native_point_cache_gain import native_graph
from native_window_workload import replay
from raw_native_fringe_store import write as write_raw
from raw_rfc_lifetimes import RawPlan
from selected_posting_store import write as write_posts
from vindex_dated_plan import NativePlan
from vindex_dated_storage import COMMON, _flags, _packed, _rank, _write, write_map
from vindex_external_audit import ExternalAudit
from vindex_lifetime_cache import write_cache


def panel(profiles, law):
    weighted = [(('name', e, key, a, b, last), weight * probability)
                for e, a, b, last, weight in profiles for key, probability in literals(law)]
    scale = lcm(*(rate.denominator for _, rate in weighted))
    return scale, [q for q, rate in weighted for _ in range(int(rate * scale))]


def capture_oracle(graph, metrics, scale, captured):
    direct = [*captured['raw_base'], *captured['post_base'], 0, *captured['map_base']]
    assert all(b * graph.denominator == a * scale for a, b in zip(graph.base, direct, strict=True))
    assert captured['fixed'] * graph.denominator == metrics['fixed_numerator'] * scale
    assert captured['inventory']['returned_records'] == sum(metrics['returned']) * scale


def physical_oracle(graph, metrics, scale, actual, selected, captured):
    assert actual['output'] == captured['output'] and actual['inventory'] == captured['inventory']
    numer = metrics['fixed_numerator'] + graph.cost(selected | metrics['prepaid'])
    assert scale * numer == actual['actual'] * graph.denominator, (scale, numer, actual['actual'], graph.denominator)
    return actual['actual']


def compact_directory(native, directory, keys):
    offsets = [0]
    for key in keys:
        offsets.append(offsets[-1] + len(key))
    (directory / 'keys').write_bytes(b''.join(keys))
    j, g = native.branch_rows, len(native.counts)
    sections = dict(root_ids=_packed(native.root_ids), branch_sites=_rank(_flags(j, native.branch_starts)),
                    bits=_packed(native.splits), leaf_sites=_rank(_flags(g, native.leaf_starts)),
                    name_offsets=_packed(offsets))
    _write(directory / 'common', COMMON, [native.identity, j, g, native.epochs], sections)
    write_map(native, directory / 'rank-derived', 'rank', leaf_hashes=False, proper_hashes=False)


def synthetic():
    rng = Random(640013)
    dates = [1, 4, 7, 12, 21, 31]
    rows = [f'raw-{p % 4}'.encode() for p in range(dates[-1])]
    posts = {b'A': [1, 2, 5, 6, 7, 8, 10, 12, 16, 18, 20, 22, 24, 29, 30], b'C': [8, 10, 29],
             b'AA': [7, 17, 19, 28], b'AAAAx': [12, 15, 29], b'AAAAy': [12, 13, 29]}
    raw = RawPlan(rows, dates)
    keys = sorted(posts)
    assert sum(i != v for i, v in enumerate(raw.canon)) > 0
    laws = [LiteralBitProduct.from_masks(b'A', b'\x03', probability=Fraction(1, 3)),
            LiteralBitProduct.from_masks(b'AA', b'\0\0')]
    families = [[(e, 0, n, False, 1) for e, n in enumerate(dates)],
                [(e, n // 3, n - n // 4, True, Fraction(3, 2)) for e, n in enumerate(dates)],
                [(e, n, n, True, Fraction(1, 2)) for e, n in enumerate(dates)]]
    profiles = [profile for family in families for profile in family]
    rng.shuffle(profiles)
    counts, inventory = [], {}
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        stock = ExternalAudit(path / 'original')
        try:
            stock.build(sorted((key, bisect_right(dates, pos) + 1, pos) for key, seq in posts.items() for pos in seq),
                        len(dates))
        finally:
            stock.close()
        native = NativePlan(path / 'original')
        _, _, _, ids = native_graph(native)
        stock_files = path / 'source'
        stock_files.mkdir()
        write_source_files(stock_files, rows, [[], *(posts[k] for k in keys)], [dates], grain=4, raw_grain=4)
        compact_directory(native, stock_files, keys)
        for law in laws:
            graph, at, post, metrics = compile_literal_selectable(raw, native, posts, profiles, law)
            mon, mat, _, mono = compile_literal_selectable(raw, native, posts, families, law, monotone=True)
            assert mat == at and mono == metrics and mon.base == graph.base and mon.denominator == graph.denominator
            scale, tasks = panel(profiles, law)
            inventory = {'empty': sum(not any(vs[0] < dates[q[1]] for vs in posts.values()) for q in tasks),
                         'future': sum(q[2] in posts and dates[q[1]] <= posts[q[2]][0] for q in tasks),
                         'never': sum(q[2] not in posts for q in tasks),
                         'positive': sum(q[2] in posts and posts[q[2]][0] < dates[q[1]] for q in tasks)}
            assert metrics['empty_map_mass'] * scale == inventory['empty']
            assert metrics['positive_mass'] * scale == inventory['positive']
            assert metrics['negative_terminal_mass'] * scale == len(tasks) - inventory['empty'] - inventory['positive']
            raw_ids = set(range(len(raw.values))) - raw.pin_ids
            post_ids, map_ids = set(range(len(post.children))), set(range(len(ids)))
            trials = [(set(), set(), set()), (raw_ids, post_ids, map_ids), (set(), set(), map_ids),
                      (set(), post.original_grain(4), set())]
            for divisor in (2, 4, 7):
                trials.append(tuple({i for i in domain if rng.randrange(divisor) == 0}
                                    for domain in (raw_ids, post_ids, map_ids)))
            captured = None
            for i, (rs, ps, ms) in enumerate(trials):
                dest = path / f'cut-law-{len(law.bits)}-{i}'
                dest.mkdir()
                for name in ('data-index', 'raw', 'authority', 'common', 'keys', 'rank-derived'):
                    (dest / name).hardlink_to(stock_files / name)
                (dest / 'raw-calendar').write_bytes(encode([dates, raw.roots]))
                write_raw(dest, raw, rs)
                with Common(stock_files, mapped=False) as original:
                    write_posts(dest, original, (post.label(v) for v in ps))
                write_cache(native, dest / 'cache', {ids[v] for v in ms}, [], [])
                args = (dest, tasks, dates, native.roots, rows, None, raw, native, ids, posts)
                if captured is None:
                    captured = replay(*args, capture=True, posting_plan=post)
                    capture_oracle(graph, metrics, scale, captured)
                selected = rs | {at.post_offset + v for v in ps} | {at.map_offset + v for v in ms}
                counts.append(physical_oracle(graph, metrics, scale, replay(*args, capture=False), selected, captured))
            print('legal bit law of length', len(law.tables), 'tasks', len(tasks), 'placements', len(trials), inventory,
                  'physical SHA counts', counts[-len(trials):], 'packet fingerprint', captured['output'], flush=True)
        assert len(set(counts)) > 2


def signed(case):
    from bench_combined_native_archive import authority
    from bench_native_point_cache_gain import FULL
    from bench_selectable_posting_archive import OUT, stored
    from check_shared_window_genesis import config
    from check_version_page_service import load
    from check_vindex_dated_storage import LARGE, OLD
    from check_vindex_lifetime_cache import NAMES, RAW

    _, dates, rows, tree, posts, signed_size, pins = load(case)
    native = NativePlan(LARGE if case == 'go' else OLD / NAMES[case] / 'dated')
    raw = RawPlan(rows, dates)
    _, _, _, ids = native_graph(native)
    base = OUT / FULL[case]
    dirs = [base / 'cut-original-population', *(base / choice / 'cut-all-addresses'
                                               for choice in ('bytes', 'reduced', 'guarded'))]
    name = 'go' if case.startswith('go') else case
    _, trust, _, wasm, driver, notes = config('go' if name == 'go' else 'sabre')
    registry = [name, trust.policy, *[str(p.resolve()) for p in (wasm, driver, notes)]]
    assert authority(dirs[0], pins, dates, raw.roots, registry) == signed_size
    eligible = [k for k, seq in posts.items() if dates[0] <= seq[0] < dates[-1] and len(k) >= 3]
    key = min(eligible, key=lambda k: (abs(posts[k][0] - dates[-1] // 2), len(k), k))
    masks = bytearray(len(key))
    for i, byte in enumerate(key):
        options = [1 << j for j in range(7) if 33 <= byte ^ (1 << j) <= 126]
        if options:
            masks[i] = options[0]
        if sum(v.bit_count() for v in masks) == 3:
            law = LiteralBitProduct.from_masks(key, bytes(masks))
            if any(v not in posts for v, _ in literals(law)):
                break
            masks[i] = 0
    else:
        raise AssertionError('no future anchor and absent literals')
    profiles = []
    for e in sorted({0, len(dates) // 2, len(dates) - 1}):
        n = dates[e]
        profiles.extend(((e, 0, n, False, 1), (e, n // 3, n - n // 7, True, 1)))
    graph, at, post, metrics = compile_literal_selectable(raw, native, posts, profiles, law)
    scale, tasks = panel(profiles, law)
    args = (tasks, dates, pins, rows, tree, raw, native, ids, posts)
    covered = [sum(k not in posts for _, _, k, *_ in tasks),
               sum(k in posts and dates[e] <= posts[k][0] for _, e, k, *_ in tasks),
               sum(k in posts and dates[e] > posts[k][0] for _, e, k, *_ in tasks)]
    assert min(covered) > 0 and sum(covered) == len(tasks) and metrics['positive_mass'] * scale == covered[-1]
    captured = replay(dirs[0], *args, capture=True, posting_plan=post)
    capture_oracle(graph, metrics, scale, captured)
    totals = []
    for dest in dirs:
        selected = stored(dest, RAW / case, raw, native, ids, post, at)
        totals.append((len(selected), physical_oracle(graph, metrics, scale, replay(dest, *args, capture=False),
                                                      selected, captured)))
    save_report(Path('tmp/all-key-sweep-audit-2026-11-29') / (case + '-literal-selectable.json'), dict(
        case=case, signed_size=signed_size, requests=len(tasks), never=covered[0], future=covered[1],
        positive=covered[2], full_packet_bytes=captured['inventory']['output_bytes'], proof_sha256=captured['output'],
        placements={key:dict(stored_words=words, producer_hashes=work)
                    for key,(words,work) in zip(('fixed', 'bytes', 'reduced', 'guarded'), totals, strict=True)}))
    print(case, 'signed source size', signed_size, 'original requests', len(tasks), 'absent/future/present', covered,
          'stored words / verified producer SHA', totals, 'packet bytes', captured['inventory']['output_bytes'],
          'packet fingerprint', captured['output'], flush=True)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', choices=('sabre', 'argon', 'go49152', 'go'))
    opts = parser.parse_args()
    if opts.source:
        signed(opts.source)
    else:
        synthetic()
