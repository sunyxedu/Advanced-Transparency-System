"""Exact digest-slot prices for the byte-addressable static hash-level grid."""

import argparse
import json
from pathlib import Path

import deployed_tlog_range as deployed


def cover(start,stop,radix):
    n=0
    while start<stop:
        w=1
        while w*radix<=stop-start and start%(w*radix)==0:w*=radix
        start+=w;n+=1
    return n


def digits(value,base):
    count=0
    while value:value,rem=divmod(value,base);count+=rem
    return count


def max_width(base,levels,width):
    n=base**levels
    if width==n:return 0
    if width==1:return (base-1)*levels
    t=width-1;v=0
    while t%base==0:v+=1;t//=base
    room=n-width;j=0
    while room>=base:j+=1;room//=base
    return (base-1)*levels-digits(width-1,base)+(base-1)*max(0,j-v)


def finite():
    total=0;shapes=0
    # Count directly on the full big-radix tree; it does not use the digit formulas or the binary relay.
    for base,levels in ((2,7),(4,4),(8,3),(16,2),(256,1)):
        n=base**levels
        def visit(x,size,lo,hi):
            if x>=hi or x+size<=lo:return 1
            if lo<=x and x+size<=hi:return 0
            child=size//base
            return sum(visit(i,child,lo,hi) for i in range(x,x+size,child))
        maxima=[0]*(n+1)
        for a in range(n):
            left=digits(a,base)
            for b in range(a+1,n+1):
                want=left+digits(n-b,base)
                assert want==visit(0,n,a,b)
                maxima[b-a]=max(maxima[b-a],want);total+=1
        assert all(maxima[k]==max_width(base,levels,k) for k in range(1,n+1));shapes+=n
    return dict(cold_intervals=total,fixed_width_extrema=shapes)


def real(folder):
    stats=json.loads((folder/'results.json').read_text());nested=json.loads((folder/'prior-results.json').read_text());n=stats['signed_size'];rows={}
    for name,entry in stats['cases'].items():
        a,b,old=entry['left'],entry['right'],entry['old']
        count=cover(0,a,256)+cover(b,old,256)+cover(old,n,256)
        assert count*32==entry['methods']['http-ranges']['cold']['hashes']
        # Independent RFC recursion: expand each opaque binary subtree to its physically exposed level-8 hashes.
        cells={p for x,w in deployed.shape(n,old,a,b) for p in deployed.perfect(x,w)}
        assert count==sum(1<<((w.bit_length()-1)%8) for _,w in cells)
        c=cover(0,a,256)+cover(b,old,256)
        if old<n:assert 32*c==nested['prior'][str(old)]['cases'][name]['methods']['http-ranges']['cold']['hashes']
        rows[name]=dict(required_direct_slots=count,required_after_checked_prior=c,detached_binary_hashes=entry['siblings'])
    return rows


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=Path('tmp/deployed-tlog-tiles-2026-11-22'));a=p.parse_args()
    print(json.dumps(dict(finite=finite(),deployed=real(a.out)),sort_keys=True))
