"""Check causal native issuance, truly partial perfect caches and exact dense-calendar counts."""

from itertools import product
from math import comb
from ct_cold_disclosure import TreeHash
from historical_successor_peaks import schedule
from online_successor_peaks import Publisher,dense_calendar
from rank_page_cover import Directory
from rfc_catalog_query import verify_inclusion


def main():
    for h in range(9):
        for k in range(h+1):
            for t in (0,1,2,3,4,10):
                assert dense_calendar(h,k,t) == sum(len(schedule(n,(1<<k)-1,t).sites) for n in range(1<<h))
    for h,k in ((32,0),(48,12),(64,63)):
        for t in (h//2,h-5):
            assert dense_calendar(h,k,t) == sum(comb(h,j)-(comb(k,j) if j<=k else 0) for j in range(t+3,h+1))
    checked = 0
    for extra,t,w in product((0,3,14),(0,1,3),(2,4,16,32)):
        leaves = []
        full = Directory(TreeHash,True)
        service = Publisher(leaves.__getitem__,extra=extra,suffix_joins=t,perfect_width=w)
        assert service.issue()==full.root()
        for n in range(1,132):
            h = TreeHash.leaf(n.to_bytes(2,'big'))
            leaves.append(h)
            full.append_leaf(h)
            service.append(h)
            if n%5==0 or n in (1,2,31,63,127,131):
                assert service.issue()==service.issue()==full.root()
        assert service.perfect_joins==len(leaves)-len(leaves).bit_count()
        assert service.fold_joins==sum(max(0,n.bit_count()-1) for n in service.heads)
        assert len(service.perfect)==sum(len(leaves)//(w<<i) for i in range(len(leaves).bit_length()))
        reader = service.reader()
        for n,root in service.heads.items():
            for pos in range(n):
                if reader.plan(n).allows(pos):
                    service.fresh = 0
                    path,join = reader.at(n,pos)
                    assert service.fresh+join<=service.join_bound()
                    verify_inclusion(n,pos,leaves[pos],root,path)
                    checked += 1
    print(checked,'old paths from streamed bounded archives and closed dense-calendar counts up to 2^64')


if __name__ == '__main__':
    main()
