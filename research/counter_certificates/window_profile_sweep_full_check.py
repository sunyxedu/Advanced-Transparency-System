"""Check the full-window compiler against the stock raw verifier, including aliased digests."""

from bisect import bisect_left
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
from random import Random
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from laminar_rank_log import frontier
from native_consistency_cache import coded
from rank_page_cover import Directory
from raw_rfc_lifetimes import RawPlan
from window_profile_sweep_full import compile_full_rates


def check_stream(rows, dates, posts, profiles, weights):
    plan = RawPlan(rows, dates)
    directory = Directory(TreeHash, True)
    for row in rows:
        directory.append_leaf(TreeHash.leaf(row))
    direct = [0] * len(plan.values)
    returned = [0] * len(rows)
    digest_traffic = Counter()
    queried = alias_panels = nonempty = joins = 0
    for epoch, lo, hi, rate in profiles:
        n = dates[epoch]
        ref = directory.at(n)
        assert ref.root == plan.roots[epoch]
        for key, seq in posts.items():
            if not seq or seq[0] >= n:
                continue
            key_rate = rate * (1 if weights is None else weights[key])
            hits = seq[bisect_left(seq, lo):bisect_left(seq, hi)]
            addresses = []
            digests = []

            def subroot(a, size):
                addr = coded(plan, epoch, a, size)
                digest = ref.subroot(a, size)
                assert digest == plan.values[addr]
                addresses.append(addr)
                digests.append(digest)
                return digest

            cut = SimpleNamespace(n=n, root=ref.root, subroot=subroot)
            frontier(cut, hits)
            assert len(set(addresses)) == len(addresses)
            for addr, digest in zip(addresses, digests, strict=True):
                direct[addr] += key_rate
                digest_traffic[digest] += key_rate
            for pos in hits:
                returned[pos] += key_rate
            if hits:
                joins += key_rate * (len(addresses) - 1)
                nonempty += key_rate
            queried += 1
            alias_panels += len(set(digests)) < len(digests)

    actual, stats = compile_full_rates(plan, posts, profiles, key_weights=weights)
    assert actual == direct and stats["returned"] == returned
    assert stats["nonempty"] == nonempty and stats["fixed_outer"] == joins
    combined = Counter()
    for addr, mass in enumerate(actual):
        combined[plan.values[plan.canon[addr]]] += mass
    assert combined == digest_traffic
    return queried, alias_panels, stats["left_clipped_peaks"]


def check():
    rng = Random(271135)
    cases = panels = aliases = partials = 0
    assert check_stream([], [], {}, [], None) == (0, 0, 0)
    for n in [*range(1, 28), 32, 33, 63, 64, 65, 97]:
        dates = sorted({n, 1, *rng.sample(range(1, n + 1), min(n, 7))})
        # Identical records can trigger different keys in a causal mapper.
        rows = [bytes([p % 3 if n % 3 else 0]) for p in range(n)]
        posts = defaultdict(list)
        posts["never"] = []
        for p in range(n):
            for k in rng.sample(range(7), rng.randrange(4)):
                posts[k].append(p)
            for k in (["all"] if n % 2 else []):
                posts[k].append(p)
        profiles = []
        for epoch, cutoff in enumerate(dates):
            if n <= 12:
                windows = [(a, b) for b in range(cutoff + 1) for a in range(b + 1)]
            else:
                windows = [(0, cutoff), (cutoff, cutoff), (0, 0), (cutoff // 3, cutoff)]
                windows.extend(sorted((rng.randrange(cutoff + 1), rng.randrange(cutoff + 1)))
                               for _ in range(8))
            for a, b in windows:
                profiles.append((epoch, a, b, Fraction(rng.randrange(7), rng.randrange(1, 5))))
        profiles.extend(profiles[:3])
        rng.shuffle(profiles)
        weights = {k: Fraction(rng.randrange(8), rng.randrange(1, 5)) for k in posts}
        for law in (None, weights):
            qs, dup, cut = check_stream(rows, dates, posts, profiles, law)
            panels += qs
            aliases += dup
            partials += cut
            cases += 1
    assert aliases > 0 and partials > 0
    print(cases, "calendars;", panels, "native proofs;", aliases,
          "contain repeated digest values at distinct addresses;", partials, "left-clipped peaks")


def check_source(case):
    from all_key_raw_windows import compile_rates
    from check_causal_native_archive import authority
    from check_shared_window_genesis import config
    from check_version_page_service import load
    from vindex_cold_windows import authenticate_raw

    _, dates, rows, tree, posts, signed_size, _ = load(case)
    source = "go" if case.startswith("go") else case
    proof, *_ = authority(case, dates)
    verifier = config("go" if source == "go" else "sabre")[-1]
    plan = RawPlan(rows, dates)
    assert authenticate_raw(source, len(rows), plan.roots[-1], proof, verifier) == signed_size
    assert plan.roots == [tree.at(n).root for n in dates]
    rng = Random(273899)
    profiles = []
    for e, n in enumerate(dates):
        lo, hi = sorted((rng.randrange(n + 1), rng.randrange(n + 1)))
        profiles.extend(((e, 0, n, 1), (e, n // 3, n - n // 7, 7), (e, lo, hi, 11)))
    rng.shuffle(profiles)
    direct, stats = compile_full_rates(plan, posts, profiles)
    reference, prev_stats = compile_rates(plan, posts, profiles, [])
    assert direct == reference
    assert all(stats[field] == prev_stats[field] for field in ("nonempty", "fixed_outer", "returned"))
    name_order = sorted(posts)
    weighted = {k: (i % 5) for i, k in enumerate(name_order)}
    # Use independent literal multiproofs on an all-date slice containing
    # absent-at-birth, singleton and repeating keys, including highest incidence.
    chosen = set(rng.sample(name_order, min(7, len(name_order))))
    chosen.update(sorted(posts, key=lambda k: (-len(posts[k]), k))[:1])
    slice_posts = {k: posts[k] for k in chosen}
    independent, _, _ = check_stream(rows, dates, slice_posts, profiles, weighted)
    digest = sha256(" ".join(map(str, direct)).encode("ascii")).hexdigest()
    print(case, len(rows), "rows,", len(dates), "dates,", len(posts), "names,",
          len(profiles), "profiles,", independent, "original weighted proofs;",
          len(direct), "matching operand rates with SHA-256", digest, flush=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", choices=("sabre", "argon", "go49152", "go"))
    args = parser.parse_args()
    if args.source:
        check_source(args.source)
    else:
        check()
