"""Evaluate all historical repair dependencies explicitly and certify the causal budget decisions."""

from functools import lru_cache
from random import Random

from batch_spine_hashes import BRANCH,LEAF,NIL,layout_for
from batch_spine_history import History
from batch_spine_repair import choose
from ct_cold_disclosure import TreeHash


def main():
    rng=Random(79088);aggregate_checks=0
    for profile in (1,2,64):
        history=History(profile,TreeHash.leaf(b'sentinel'))
        for epoch in range(30):
            n=history.heads[-1].slots
            size=0 if epoch%4==1 else rng.randrange(9)
            change=sorted([*rng.sample(range(n),rng.randrange(n+1)),*range(n,n+size)])
            history.publish({s:TreeHash.leaf(str((epoch,s)).encode()) for s in change})
        for budget in (0,4,16,64,256):
            retained,stats=choose(history,budget)
            counted=[0,0];peaks=[0,0]
            @lru_cache(None)
            def actual(ref):
                nonlocal aggregate_checks
                if ref==NIL:return 0
                t=history.tokens[ref]
                if t.kind==LEAF:return 2
                shape,bounds=layout_for(history.heads[t.epoch].slots,profile)
                lo=bounds.index(t.bottom);hi=bounds.index(t.top)
                structural=hi-lo-1
                for j in range(lo,hi):
                    cells=history.material(t,j,shape)
                    structural+=2*len(cells)-1+sum(actual(child) for child in cells)
                keep=ref in retained
                assert keep==(structural>budget)
                c=1+(1 if keep else structural)+(0 if t.kind==BRANCH else actual(t.child))
                counted[int(keep)]+=1;aggregate_checks+=1
                if not keep:peaks[0]=max(peaks[0],structural)
                peaks[1]=max(peaks[1],c)
                assert c<=2*budget+4
                return c
            for _,ref in history.owners.items():actual(ref)
            assert counted==[stats['omitted'],stats['retained']]
            assert peaks==[stats['peak_omitted_units'],stats['peak_label_units']]
    print(aggregate_checks,"genuine historical aggregate restores, causal retention choices and full label bounds checked")


if __name__=='__main__':main()
