"""Exhaust exact suffix-cache optima, then verify every generated proof against the public RFC algorithm."""

import argparse
from base64 import b64decode
import json
from math import comb
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_consistency_cache import PublishedCuts, SuffixCache, all_depths, calendar_depths
from rfc_disk_paths import Files, Reader, Writer


class Shape:
    def __init__(self, n):
        self.n = n

    def subroot(self, start, size):
        return start,size


def actual_demands(n, sizes):
    result = {}
    for m in sizes:
        shape = consistency_path(Shape(n),m)
        ragged = [width for _,width in shape if width & (width-1)]
        assert len(ragged)<=1
        for width in ragged:
            depth = n.bit_count()-width.bit_count()
            result[depth] = min(result.get(depth,len(shape)),len(shape))
    return result


def minimum(s, demands, factor, allowance):
    last = max(0,s-1)
    min_hashes = min_words = last
    for mask in range(1 << max(0,last-1)):
        depths = [j for j in range(1,last) if mask & (1 << (j-1))] + [last]
        if all(next(t for t in depths if t>=j)-j <= factor*q+allowance for j,q in demands.items()):
            min_words = min(min_words,len(depths)-1)
            min_hashes = min(min_hashes,last-depths[0])
    return min_words,min_hashes


def compare(s, demands, depths, factor, allowance):
    terminal = max(0,s-1)
    assert minimum(s,demands,factor,allowance) == (len(depths), terminal-depths[0] if depths else 0)


def optima():
    checked = 0
    for s in range(1,14):
        demands = {j:1 if j==1 else j+1 for j in range(1,s-1)}
        for a in (0,1,2,5):
            for b in (0,1,2,6):
                depths = all_depths(s,a,b)
                compare(s,demands,depths,a,b)
                assert depths == calendar_depths(s,demands.items(),a,b)
                checked += 1
    # Restrict admitted old pins. Within an endpoint's different peak classes
    # this can make the right endpoints of candidate intervals nonmonotone.
    rng = Random(153)
    for mask in range(256):
        n = 127
        options = [9,15,32,64,72,97,116,125]
        selected = [m for i,m in enumerate(options) if mask & (1<<i)]
        calendar = PublishedCuts()
        for cut in selected:
            calendar.add(cut)
        desired = actual_demands(n,selected)
        assert dict(calendar.demands(n)) == desired
        for a,b in ((0,0),(0,2),(1,0),(2,1)):
            compare(n.bit_count(),desired,calendar_depths(n.bit_count(),desired.items(),a,b),a,b)
            checked += 1
    for _ in range(380):
        n = rng.randrange(2,2500)
        selected = sorted(rng.sample(range(1,n),rng.randrange(min(38,n))))
        calendar = PublishedCuts()
        for p in selected:
            calendar.add(p)
        desired = actual_demands(n,selected)
        assert dict(calendar.demands(n)) == desired
        a, b = rng.randrange(4), rng.randrange(5)
        compare(n.bit_count(),desired,calendar_depths(n.bit_count(),desired.items(),a,b),a,b)
        checked += 1
    return checked


def direct_counts(h, a, b):
    hashes = words = 0
    for s in range(1,h+1):
        # Adding the endpoint 2**h and discarding zero changes neither cost.
        endpoints = comb(h,s)
        words += endpoints*len(all_depths(s,a,b))
        hashes += endpoints*max(0,s-2-a-b)
    return dict(height=h, factor=a, allowance=b, retained_hashes=words, preprocessing_hashes=hashes)


def exercise(work, vectors):
    tree = Directory(TreeHash,True)
    all_caches = [SuffixCache(a,b) for a,b in ((0,0),(0,3),(1,0),(3,2))]
    limited = SuffixCache(1,published_only=True)
    rng = Random(8371)
    checked = constrained = 0
    with Files(work,create=True) as files:
        writer, reader = Writer(files), Reader(files)
        for n in range(1,1025):
            data = bytes([n-1]) if n<=65 else f'entry {n}'.encode()
            tree.append_leaf(TreeHash.leaf(data))
            writer.append(data)
            for cache in all_caches:
                old_cost = cache.hashes
                cache.publish(n,writer.frontier.peaks)
                assert cache.hashes-old_cost == max(0,n.bit_count()-2-cache.factor-cache.allowance)
            if n%3 == 1 or n%7 == 0:
                limited.publish(n,writer.frontier.peaks)
            cut = tree.at(n)
            stops = range(n+1) if n<=105 else {0,n,n-1,*(rng.randrange(n) for _ in range(6))}
            for m in stops:
                want = consistency_path(cut,m)
                for cache in all_caches:
                    view = cache.cut(n,reader.perfect)
                    assert view.consistency(m) == want and view.fresh <= cache.factor*len(want)+cache.allowance
                    checked += 1
                if n in limited.rows:
                    view = limited.cut(n,reader.perfect)
                    assert view.consistency(m) == want
                    if m==0 or m in limited.rows:
                        assert view.fresh<=len(want)
                        constrained += 1
        oracle_cases = 0
        if vectors:
            for line in vectors.read_bytes().splitlines():
                n,i,root,_,path = json.loads(line)
                got = all_caches[2].cut(n,reader.perfect).consistency(i+1)
                assert got == tuple(b64decode(v) for v in path or ())
                verify_consistency(i+1,n,tree.at(i+1).root,b64decode(root),got)
                oracle_cases += 1
        for cache in all_caches:
            counts = direct_counts(10,cache.factor,cache.allowance)
            assert (cache.stored,cache.hashes)==(counts['retained_hashes'],counts['preprocessing_hashes'])
    return dict(checked=checked, published_pairs=constrained, upstream=oracle_cases)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--vectors',type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        report = exercise(Path(tmp),args.vectors)
    report['exact_optima'] = optima()
    report['all_cuts'] = [direct_counts(h,a,0) for h in (10,20,40) for a in (0,1,4)]
    print(json.dumps(report,sort_keys=True))
