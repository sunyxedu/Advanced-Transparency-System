"""Check every source-derived old key, response ordinal, and native frontier operand on short calendars."""

from bisect import bisect_left
from collections import defaultdict
from random import Random
from types import SimpleNamespace

from all_key_raw_windows import compile_rates
from laminar_rank_log import frontier
from native_consistency_cache import coded
from raw_rfc_lifetimes import RawPlan
from all_key_posting_windows import all_posting
from rank_page_cover import split_size
from vindex_external_audit import indexed_window


def enumerate_posting(dates, posts, profiles, grain):
    total=0
    for family in profiles:
        for e,lo,hi,latest,weight in family:
            for seq in posts.values():
                count=bisect_left(seq,dates[e])
                if not count:
                    continue
                available={}
                hashes=0
                def subtree(a,w):
                    nonlocal hashes
                    if not w & (w-1) and w>=grain:
                        return bytes(32)
                    if w>1:
                        k=split_size(w)
                        subtree(a,k)
                        subtree(a+k,w-k)
                    hashes+=1
                    return bytes(32)
                def read(a,w):
                    if (a,w) not in available:available[a,w]=subtree(a,w)
                    return available[a,w]
                read(0,count)
                indexed_window(count,lo,hi,latest,lambda p:bisect_left(seq,p,0,count),
                               seq.__getitem__,lambda a,b:tuple(seq[a:b]),read)
                total+=hashes*weight
    return total


def enumerate_rates(plan, posts, full, latest):
    counts = [0] * len(plan.values)
    joins = nonempty = lookups = 0
    for profiles, only_last in ((full, False), (latest, True)):
        for e, lo, hi, weight in profiles:
            n = plan.dates[e]
            args = []
            def operand(a, w):
                v = coded(plan, e, a, w)
                args.append(v)
                return plan.values[v]
            cut = SimpleNamespace(n=n, root=plan.roots[e], subroot=operand)
            for seq in posts.values():
                if seq[0] >= n:
                    continue
                points = seq[bisect_left(seq, lo):bisect_left(seq, hi)]
                args.clear()
                frontier(cut, points[-1:] if only_last else points)
                for v in args:
                    counts[v] += weight
                if args:
                    joins += weight * (len(args) - 1)
                    nonempty += weight
                lookups += 1
    return counts, joins, nonempty, lookups


def check():
    rng = Random(204731)
    cases = lookups = 0
    for n in range(2, 34):
        dates = sorted({n, *rng.sample(range(1, n + 1), min(6, n))})
        rows = [f"record-{i}".encode() for i in range(n)]
        plan = RawPlan(rows, dates)
        posts = defaultdict(list)
        for p in range(n):
            for key in rng.sample(range(9), rng.randrange(5)):
                posts[key].append(p)
        full, latest = [], []
        for e, stop in enumerate(dates):
            for table in (full, latest):
                table.append((e, 0, stop, 1))
                table.append((e, stop, stop, 5))
                for _ in range(4):
                    a, b = sorted(rng.sample(range(stop + 1), 2))
                    table.append((e, a, b, rng.randrange(1, 5)))
        repeated = RawPlan([bytes([p % 3]) for p in range(n)], dates)
        for original in (plan, repeated):
            for a, b in ((full, []), ([], latest), (full, latest)):
                native, joins, names, count = enumerate_rates(original, posts, a, b)
                aggregated, stats = compile_rates(original, posts, a, b)
                assert aggregated == native and stats["fixed_outer"] == joins and stats["nonempty"] == names
                cases += 1
                lookups += count
        # The three pointers can move backwards as well as forwards.
        families=[[(e,a,b,False,w) for e,a,b,w in full],[(e,a,b,True,w) for e,a,b,w in latest]]
        for part in families:rng.shuffle(part)
        for grain in (1,2,8):
            got,_=all_posting(dates,posts,families,grain)
            assert got==enumerate_posting(dates,posts,families,grain)
    print(cases, "weighted all-name calendars agreed on every address;", lookups, "original key/window proofs")


if __name__ == "__main__":
    check()
