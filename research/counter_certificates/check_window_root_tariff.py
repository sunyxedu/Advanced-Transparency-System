"""Exhaustive small native tariff checks and actual lookup from source-enrolled posting arrays."""

import argparse
from hashlib import sha256
from random import Random
from time import process_time

from canonical_window_tariff import NativeCache, build, power, power_lower, ragged_lower, schedule, select
from check_matched_vindex_pages import save_report
from check_version_page_service import load
from check_window_content_roots import OUT, direct
from check_window_enumeration import original_maps
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from nested_postings import atom
from packed_digit_runs import require
from window_content_roots import native_ranges


def enumerate_optima(n):
    pairs = [(a,a+m) for m in range(2,n+1) for a in range(n-m+1)]
    full = [len(pairs)+1]*n
    ragged = full[:]
    for mask in range(1 << len(pairs)):
        cost, relaxed = {},{}
        nonperfect = 0
        for i,(a,b) in enumerate(pairs):
            mid = a+(1 << ((b-a-1).bit_length()-1))
            saved = mask >> i & 1
            cost[a,b] = 0 if saved else 1+cost.get((a,mid),0)+cost.get((mid,b),0)
            if power(b-a):
                relaxed[a,b] = 0
            else:
                nonperfect += int(saved)
                relaxed[a,b] = 0 if saved else 1+relaxed.get((a,mid),0)+relaxed.get((mid,b),0)
        for t in range(max(cost.values(),default=0),n):
            full[t] = min(full[t],mask.bit_count())
        for t in range(max(relaxed.values(),default=0),n):
            ragged[t] = min(ragged[t],nonperfect)
    return full,ragged


def selfcheck():
    for n in range(1,7):
        full,ragged = enumerate_optima(n)
        for t in range(n):
            a,b = power_lower(n,t),ragged_lower(n,t)
            require(b == ragged[t] and a+b <= full[t] <= select(n,t)[0], 'incorrect unrestricted interval bound')
    scope = sha256(b'independent-small-fixture').digest()
    for n in range(1,23):
        leaves = [atom(i*3,sha256(bytes([i])).digest()) for i in range(n)]
        goals = {(a,b):direct(leaves,a,b) for a in range(n+1) for b in range(a,n+1)}
        for d in range(n.bit_length()+1):
            for g in range(1,n.bit_length()+2):
                price,cap,m,_,_ = schedule(n,d,g)
                blob, _ = build(leaves,scope,d,g)
                store = NativeCache(blob,sha256(blob).digest(),scope,leaves)
                maximum = 0
                for (a,b),target in goals.items():
                    got,work = store.read(a,b)
                    require(got == target,'shifted native lookup differs from original fold')
                    maximum = max(maximum, work)
                require(len(blob) == 82+32*price and maximum == cap and store.read(0,m)[1] == cap,
                        'wrong physical price, worst work or extremal length')
    print('All literal subsets through six leaves and all candidate families through 22 leaves passed.')


def actual(case,budgets):
    loc,dates,raw,tree,posts,signed,pins = load(case)
    groups = original_maps(posts,dates,pins)
    key = min(posts,key=lambda name:(-len(posts[name]),name))
    ps = posts[key]
    leaves = [atom(p,TreeHash.leaf(raw[p])) for p in ps]
    scope = sha256(encode([case, TreeHash.leaf(key), dates[-1], tree.at(dates[-1]).root, pins[-1]])).digest()
    n = len(ps)
    budgets = budgets or [max(1,n.bit_length()-4),n.bit_length(),2*n.bit_length(),4*n.bit_length()]
    rng = Random(27352)
    windows = [(0,n),(n,n),(0,1)]+[tuple(sorted([rng.randrange(n+1),rng.randrange(n+1)])) for _ in range(128)]
    decisions = [select(n,t) for t in budgets]
    windows += [(0,m) for _,_,_,_,m in decisions]
    wanted,shared = native_ranges(leaves,windows)
    reports = {}
    for t,(price,maximum,d,g,m) in zip(budgets,decisions,strict=True):
        start = process_time()
        disk,pub = build(leaves,scope,d,g)
        setup = process_time()-start
        (OUT/f'{case}-hot-{t}.cache').write_bytes(disk)
        stamp = sha256(disk).digest()
        index = NativeCache((OUT/f'{case}-hot-{t}.cache').read_bytes(),stamp,scope,leaves)
        tic = process_time()
        work = 0
        for a,b in windows:
            ans,steps = index.read(a,b)
            require(ans == wanted[a,b] and steps <= t,'unverified original result or excess fresh joins')
            work += steps
        elapsed = process_time()-tic
        require(index.read(0,m)[1] == maximum, 'did not attain exact predicted original work')
        bad = bytearray(disk)
        bad[-1] ^= 1
        try:
            NativeCache(bytes(bad),stamp,scope,leaves)
        except ValueError:
            pass
        else:
            raise ValueError('modified prior custody accepted')
        wrong = leaves[:]
        wrong[0] = atom(ps[0],bytes(32))
        try:
            NativeCache(disk,stamp,scope,wrong)
        except ValueError:
            pass
        else:
            raise ValueError('unregistered result contents accepted')
        reports[t] = dict(d=d,g=g,word_count=price,bytes=len(disk),max=maximum,attaining_length=m,
                          power_words_lower=power_lower(n,t),ragged_words_lower=ragged_lower(n,t),
                          native_builder_joins=pub,publisher_cpu=setup,total_work=work,query_cpu=elapsed,
                          enrolled_file_sha256=stamp.hex())
    save_report(OUT/(case+'-hot-tariffs.json'),dict(case=case, original_rows=len(raw), original_signed_size=signed,
                original_map_roots=len(dates),native_updates=groups,key=key.decode(),occurrences=n,requested=len(windows),
                independent_scope=scope.hex(),uncached_joint_work=dict(shared),results=reports,
                role='Derived local cache after signed original input, full approved mapper replay and old map checks. '
                     'The derived cache hash must be retained from that independent enrollment. A new client otherwise '
                     'uses the original authenticated completion and raw body proofs when validating these references.'))
    print(case,key,n,[(k,v['word_count'],v['max']) for k,v in reports.items()],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',nargs='?',choices=('go','go49152','sabre','argon'))
    cli.add_argument('--budgets',type=int,nargs='+')
    args = cli.parse_args()
    if args.case:
        OUT.mkdir(parents=True,exist_ok=True)
        actual(args.case,args.budgets)
    else:
        selfcheck()
