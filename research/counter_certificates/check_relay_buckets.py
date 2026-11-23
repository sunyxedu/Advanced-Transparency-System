"""Independently check box richness and containment over complete point-induced rectangle families."""

from itertools import permutations
from random import Random

from relay_bucket_plan import boxes,build


def verify(ranks,width):
    b=boxes(ranks,width)
    n=len(ranks)
    for lx,rx,ly,ry in b:
        assert 0<=lx<=rx<n and 0<=ly<=ry<n
        assert sum(ly<=ranks[x]<=ry for x in range(lx,rx+1))>=width
    # Start with exact y-spans of candidate boxes inside the current x query.
    # A suffix on y-low and prefix on y-high cover every pair of possible bounds.
    threshold=8*width-7
    tested=0
    for xlo in range(n):
        counts=[0]*n
        within=[x for x in b if x[0]>=xlo]
        for xhi in range(xlo,n):
            counts[ranks[xhi]]+=1
            if xhi-xlo+1<threshold:
                continue
            size_prefix=[0]
            for c in counts:
                size_prefix.append(size_prefix[-1]+c)
            smallest=[n]*n
            for _,right,low,high in within:
                if right<=xhi:
                    smallest[low]=min(smallest[low],high)
            for ylo in range(n-2,-1,-1):
                smallest[ylo]=min(smallest[ylo],smallest[ylo+1])
            for ylo in range(n):
                for yhi in range(ylo,n):
                    if size_prefix[yhi+1]-size_prefix[ylo]>=threshold:
                        assert smallest[ylo]<=yhi,(ranks,width,(xlo,xhi,ylo,yhi),b)
                        tested+=1
    return tested


def containment():
    rng=Random(91457)
    checked=0
    for n in range(1,7):
        for r in permutations(range(n)):
            checked+=verify(r,1)
    for n in (9,12,19,27,37):
        for r in [list(range(n)),list(range(n-1,-1,-1)),*[rng.sample(range(n),n) for _ in range(6)]]:
            for w in range(2,(n+7)//8+1):
                checked+=verify(r,w)
    for bad in (([0,0],1),([-1],1),([0,1],3)):
        try:
            boxes(*bad)
        except ValueError:
            pass
        else:
            raise AssertionError('malformed permutation or width accepted')
    return checked


if __name__=='__main__':
    build()
    print(containment(),flush=True)
