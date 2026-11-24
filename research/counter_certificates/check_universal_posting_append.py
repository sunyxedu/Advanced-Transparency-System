"""Verify reusable old openings, their certified count/budget, and the first ambiguous suffix."""

from itertools import combinations
from random import Random

from check_ordinal_posting_guards import possible
from check_untyped_rfc_extension import skeleton
from ct_cold_disclosure import TreeHash
from optimal_posting_guards import read_peaks
from compact_manifest_projection import natural
from monotone_graph import Reader
from rank_page_cover import Directory
from universal_posting_append import make,open_old
from vindex_history import leaf


def check():
    rng=Random(473)
    exact=limited=pairs=0
    for _ in range(430):
        n=rng.randrange(1,51)
        ps=[]
        tree=Directory(TreeHash,True)
        start=rng.randrange(30)
        p=start
        for _ in range(n+95):
            p+=rng.randrange(1,6)
            ps.append(p)
            tree.append_leaf(leaf(p))
        k=rng.randrange(1,24)
        count_requested=rng.randrange(5)==0
        cut=tree.at(n)
        packet=make(cut,ps,k,start=start,counted=count_requested)
        opening=open_old(cut.root,start,ps[n],packet)
        src=Reader(packet)
        assert src.take(4)==b'UPA1'
        last=natural(src)
        m=src.number(1)
        _,guards,ends=read_peaks(src,m,start,last)
        states=[hs for hs in combinations(range((last-start).bit_length()),m)
                if possible(hs[::-1],guards,start,last,ends)]
        assert states
        horizon=opening.max_appends
        if horizon is None:
            assert len(states)==1 and opening.known_count==n
            exact+=1
        else:
            assert horizon>=k and not count_requested and len(states)>1
            assert len({skeleton(v,horizon) for v in states})==1
            assert len({skeleton(v,horizon+1) for v in states})>1
            limited+=1
        span=min(90,horizon) if horizon is not None else 90
        dates=sorted([0,0,k,span,span,*[rng.randrange(span+1) for _ in range(7)]])
        expected=[tree.at(n+d).root for d in dates]
        assert opening.roots(ps[n+span],ps[n:n+span],dates)==expected
        active=opening.resume()
        previous=0
        for d,root in zip(dates,expected,strict=True):
            assert active.advance(ps[n+d],ps[n+previous:n+d])==root
            previous=d
        assert active.remaining==(None if horizon is None else horizon-span)
        if horizon is not None and horizon<90:
            try:
                opening.roots(ps[n+horizon+1],ps[n:n+horizon+1],[horizon+1])
            except ValueError:
                pass
            else:
                raise AssertionError('accepted suffix past the authenticated horizon')
            before=active.root,active.raw_end,list(active.stack)
            try:
                active.advance(ps[n+horizon+1],[ps[n+horizon]])
            except ValueError:
                assert before==(active.root,active.raw_end,active.stack)
            else:
                raise AssertionError('cross-release continuation exceeded its old capacity')
        pairs+=len(dates)
    print(exact,'exact old counts;',limited,'bounded openings with distinct next expressions;',pairs,'native old-date roots')


if __name__=='__main__':
    check()
