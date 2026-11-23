"""Validate linear uniform range and latest costs against physical RFC contours and all possible cuts."""

from itertools import product
from random import Random
from rank_page_cover import split_size
from window_anchor_frontier import Windows,choose,hierarchy,raw_depth,triangle


def original(n):
    table={}
    def make(lo,size,depth):
        table[lo,size]=depth
        if size>1:
            width=split_size(size);make(lo,width,depth+1);make(lo+width,size-width,depth+1)
    make(0,n,0)
    return table


def count(lo,size,target):
    if not target:return 1,0
    if size==1:return 0,0
    width=split_size(size)
    l,a=count(lo,width,tuple(i for i in target if i<lo+width))
    r,b=count(lo+width,size-width,tuple(i for i in target if i>=lo+width))
    return l+r,a+b+1


def costs(nodes,i,a,b,c):
    v=nodes[i]
    yield a+v.words*b+v.joins*c
    if v.children:
        l,r=v.children
        yield from (x+y for x,y in product(costs(nodes,l,a,b,c),costs(nodes,r,a,b,c)))


def main():
    rng=Random(557);checks=nodes_seen=0
    for n in range(1,30):
        table=original(n)
        assert all(depth==raw_depth(n,*span) for span,depth in table.items())
        for _ in range(5):
            points=sorted(rng.sample(range(n),rng.randint(1,min(9,n))))
            all_windows=[(a,b) for a in range(n) for b in range(a+1,n+1)]
            for latest in (False,True):
                law=Windows(n,points,latest=latest)
                nodes=hierarchy(n,points,law)
                expected=hierarchy(n,points,Windows(n,points,latest=latest,observed=all_windows))
                assert nodes==expected
                for queries in (all_windows,rng.sample(all_windows,min(11,len(all_windows)))):
                    selected=hierarchy(n,points,Windows(n,points,latest=latest,observed=queries))
                    for v in selected:
                        hits=hulls=words=joins=0
                        for a,b in queries:
                            raw=[i for i in points if a<=i<b]
                            if latest and raw:a=raw[-1];raw=raw[-1:]
                            hulls+=int(a<=points[v.b-1] and b>points[v.a])
                            chosen=tuple(i for i in raw if v.lo<=i<v.lo+v.size)
                            if chosen:
                                hits+=1;s,j=count(v.lo,v.size,chosen);words+=s;joins+=j
                        assert (hits,hulls,words,joins)==(v.hits,v.hull,v.words,v.joins)
                        nodes_seen+=1
                    a,b,c=(rng.randrange(13) for _ in range(3))
                    best,cut=choose(selected,binding=a,word=b,join=c)
                    assert best==min(costs(selected,len(selected)-1,a,b,c))
                    assert sum(v.b-v.a for v in cut)==len(points)
                    checks+=1
    print(checks,'entire window and observed workload optima;',nodes_seen,'native subtree tariff comparisons')


if __name__=='__main__':main()
