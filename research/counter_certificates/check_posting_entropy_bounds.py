"""Exact finite checks for the fixed-histogram lower bound and the two-key depth threshold."""

import argparse
from fractions import Fraction
from hashlib import sha256
from itertools import combinations,groupby
from math import comb
from pathlib import Path

from catalog_splice_epoch import carries
from check_matched_vindex_pages import save_report
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from posting_block_catalog import advance


def choose(n,r):
    return comb(n,r) if 0 <= r <= n else 0


def color_changes(counts,right):
    colors = []
    start = 0
    for c in counts:
        r = sum(v in right for v in range(start,start+c))
        colors.extend([0]*(c-r)+[1]*r)
        start += c
    return sum(a != b for a,b in zip(colors,colors[1:]))


def exact_expectation(counts):
    n = sum(counts)
    h = n//2
    den = choose(n,h)
    one_side = [Fraction(choose(n-c,h-c),den) for c in counts]
    internal = sum(1-2*p for p in one_side)
    boundaries = 0
    for i,(a,b) in enumerate(zip(counts,counts[1:])):
        joint = Fraction(choose(n-a-b,h-a),den)
        boundaries += 1-one_side[i]-one_side[i+1]+2*joint
    return internal+boundaries


def finite():
    count = assignments = 0
    for n in (2,4,6,8,10):
        for mask in range(1 << (n-1)):
            stops = [0,*[k for k in range(1,n) if mask >> (k-1) & 1],n]
            sizes = [b-a for a,b in zip(stops,stops[1:])]
            exact = exact_expectation(sizes)
            require(exact >= Fraction(len(sizes),2),'distinct native boundary inequality failed')
            if n <= 8:
                ways = list(combinations(range(n),n//2))
                assignments += len(ways)
                total = sum(color_changes(sizes,set(rs)) for rs in ways)
                require(exact == Fraction(total,len(ways)),'without-replacement boundary probability differs')
            count += 1
    return dict(histograms=count,half_assignments=assignments)


def grid(h):
    n = 1 << h
    length = 1 << (4*h-1).bit_length()
    require(n%length == 0,'requires a larger dyadic grid')
    data = []
    old = 0
    for q in range(1,n//length+1):
        end = q*length//2+(q & -q).bit_length()-1
        a = end-old
        require(length//4 <= a <= 3*length//4,'invalid hard colour count')
        data.extend([b'A']*a+[b'B']*(length-a))
        old = end
    return data


def intern(root,seen):
    stack = [root]
    while stack:
        v = stack.pop()
        if v.head.n > 1 and v.head.digest not in seen:
            seen.add(v.head.digest)
            stack.extend((v.left,v.right))


def synthetic(h):
    tags = grid(h)
    leaves = [leaf(k,p,sha256(p.to_bytes(8,'big')).digest()) for p,k in enumerate(tags)]
    policies = {}
    for mode in ('perfect','posting-block','reused-posting-block','splice'):
        seen,issued = set(),set()
        slack = [0,0]
        ends = {}
        def observe(node):
            s = node.head.n
            offset = ends.get(s,0)
            ends[s] = offset+1
            intern(node,seen)
            if offset%2 == 0 or s == len(leaves):
                intern(node,issued)
            extra = node.head.height-(s-1).bit_length()
            slack[0] += extra != 0
            slack[1] = max(slack[1],extra)
        if mode in ('perfect','splice'):
            _,joins = carries([],leaves,mode,finished=lambda a,b,node,p:observe(node))
        else:
            _,_,work = advance([],{},leaves,lambda cell:observe(cell.root),reuse=mode.startswith('reused'))
            joins = work['aligned_joins']+work['assembly_joins']
        policies[mode] = dict(all_nodes=len(seen),actual_maximal_peak_nodes=len(issued),
                              fresh_native_join_calls=joins,nonminimum_cells=slack[0],maximum_extra_levels=slack[1])
    return dict(height=h,n=len(tags),populations={k.decode():sum(1 for _ in g) for k,g in groupby(sorted(tags))},
                policies=policies)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--heights',nargs='*',type=int,default=[8,10,12,14,16])
    args = cli.parse_args()
    out = Path('tmp/one-level-posting-blocks-2026-11-25')
    verification = finite()
    grids = []
    for h in args.heights:
        d = synthetic(h)
        grids.append(d)
        save_report(out/'two-key-grid.json',dict(verification=verification,grids=grids))
        print(h,{m:q['all_nodes'] for m,q in d['policies'].items()},flush=True)
