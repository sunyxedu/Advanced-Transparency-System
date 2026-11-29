"""Check original fixed posting-archive work for every rank boundary in small prefixes."""

from collections import defaultdict
from fractions import Fraction
from random import Random

from check_all_key_raw_windows import enumerate_posting
from window_profile_sweep_posting import all_posting_rates, posting_costs, sweep_posting_rates


def check():
    rng = Random(314311)
    queries = calendars = 0
    for size in [*range(1, 27), 31, 32, 33, 63, 64, 65, 127, 255, 256, 257, 4095]:
        posts = {0: list(range(size))}
        bounds = ([(a, b) for a in range(size + 1) for b in range(a, size + 1)]
                  if size <= 26 else [(0, size), (size, size), (0, 0)] +
                  [sorted((rng.randrange(size + 1), rng.randrange(size + 1))) for _ in range(13)])
        for grain in (1, 2, 3, 4, 7, 8, 16, 64):
            _, page = posting_costs(grain)
            assert page(0, 0, 0, True) == page(0, 0, 0, False) == 0
            for latest in (False, True):
                for a, b in bounds:
                    # One isolated stock indexed_window for each endpoint pair
                    # tests individual exact costs, including target-root work.
                    actual = enumerate_posting([size], posts, [[(0, a, b, latest, 1)]], grain)
                    assert actual == page(size, a, b, latest), (size, a, b, latest, grain)
                    queries += 1
                # Unequal profile weights protect against some compensating
                # rank errors. Also mix independent held sizes in the next test.
                law = [(0, a, b, latest, j + 1) for j, (a, b) in enumerate(bounds)]
                expected = sum(rate * page(size, a, b, latest) for _, a, b, latest, rate in law)
                swept, events = sweep_posting_rates([size], posts, law, grain)
                assert swept == expected and events <= 4 * size
    for n in [*range(2, 25), 63, 97]:
        dates = sorted({n, 1, *rng.sample(range(1, n + 1), min(n, 6))})
        posts = defaultdict(list)
        posts["never"] = []
        for i in range(n):
            for key in rng.sample(range(8), rng.randrange(5)):
                posts[key].append(i)
        weights = {k: Fraction(rng.randrange(8), rng.randrange(1, 4)) for k in posts}
        families = []
        for latest in (False, True):
            group = []
            for e, size in enumerate(dates):
                for _ in range(5):
                    a, b = sorted((rng.randrange(size + 1), rng.randrange(size + 1)))
                    group.append((e, a, b, latest, Fraction(rng.randrange(5), rng.randrange(1, 4))))
            rng.shuffle(group)
            families.append(group)
        for grain in (1, 3, 8):
            for law in (None, weights):
                direct = sum(enumerate_posting(dates, {k: s}, families, grain)
                             * (1 if law is None else law[k]) for k, s in posts.items())
                actual, _ = all_posting_rates(dates, posts, families, grain, key_weights=law)
                swept, events = sweep_posting_rates(dates, posts, (q for f in families for q in f),
                                                    grain, key_weights=law)
                assert actual == direct == swept and events <= 4 * sum(map(len, posts.values()))
                calendars += 1
    print(queries, "stock posting openings;", calendars, "arbitrarily ordered weighted calendars")


def check_source(case):
    from all_key_posting_windows import all_posting
    from bench_backward_radix_store import Native
    from bench_combined_native_archive import OUT
    from bench_native_point_cache_gain import FULL
    from check_causal_native_archive import authority
    from check_shared_window_genesis import config
    from check_version_page_service import load
    from vindex_cold_windows import authenticate_raw

    _, dates, rows, tree, posts, signed_size, _ = load(case)
    domain = "go" if case.startswith("go") else case
    proof, *_ = authority(case, dates)
    verifier = config("go" if domain == "go" else "sabre")[-1]
    assert authenticate_raw(domain, len(rows), tree.at(len(rows)).root, proof, verifier) == signed_size
    with Native(OUT / FULL[case] / "cut-joint-exchanged") as db:
        grain = db.common.grain
    families = [[], [], [], []]
    for e, n in enumerate(dates):
        for f, (lo, hi, latest) in zip(families, ((0, n, False), (n // 3, n - n // 7, False),
                                        (0, n, True), (n // 5, n - n // 6, True)), strict=True):
            f.append((e, lo, hi, latest, 1))
    # Add two jagged families at sparse independent dates to the complete
    # signed schedule, and price them together with the monotone policies.
    rng = Random(702366)
    for latest in (False, True):
        f = []
        for e in rng.sample(range(len(dates)), min(9, len(dates))):
            lo, hi = sorted((rng.randrange(dates[e] + 1), rng.randrange(dates[e] + 1)))
            f.append((e, lo, hi, latest, 7))
        families.append(f)
    stock, moves = all_posting(dates, posts, families, grain)
    direct, moved = all_posting_rates(dates, posts, families, grain)
    swept, count = sweep_posting_rates(dates, posts, (q for family in families for q in family), grain)
    assert stock == direct == swept and moved == moves
    print(case, len(dates), "dates;", sum(map(len, families)), "mixed profiles;",
          len(posts), "names;", sum(map(len, posts.values())), "postings;",
          stock, "exact target hashes;", count, "rank intervals;", moves, "moved incidences")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", choices=("sabre", "argon", "go49152", "go"))
    args = parser.parse_args()
    if args.source:
        check_source(args.source)
    else:
        check()
