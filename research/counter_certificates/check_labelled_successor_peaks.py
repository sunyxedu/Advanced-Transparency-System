"""Independent actual-window, small-cache and ragged-bottleneck oracles for the exact native retention models."""

from itertools import combinations,product
from random import Random

from labelled_successor_peaks import LabelledCalendar,wide_window
from historical_successor_peaks import schedule
from single_successor_index import point_sections


class Ordering:
    def __init__(self, keys, shift):
        self.by_key = {}
        self.occ_id = {}
        for rank,k in enumerate(keys):
            raw = rank+shift
            self.by_key.setdefault(k,[]).append(raw)
            self.occ_id[k,raw] = rank


def feasible(key_lists,good,extra):
    for ps in key_lists:
        for i in range(len(ps)-extra):
            if not any(good[p] for p in ps[i:i+extra+1]):
                return False
    return True


def brute(key_lists,state,b,t):
    for k in range(max(state.depths,default=0)+1):
        for sites in combinations(range(1,max(state.depths,default=0)+1),k):
            flags = [any(0<=d-j<=t for j in (0,*sites)) for d in state.depths]
            by_rank = [flag for flag,width in zip(flags,state.widths) for _ in range(width)]
            if feasible(key_lists,by_rank,b):
                return k
    raise AssertionError('missing all-sites solution')


def ragged_oracle(n):
    subnodes = set()
    paths = []
    for i in range(n):
        path = [(a,w) for a,w,_ in point_sections(n,i)]
        paths.append(path)
        subnodes.update((a,w) for a,w in path if w>1)
    items = sorted(subnodes)
    def by_archive(saved,t):
        def cost(a,w):
            if w==1 or (a,w) in saved:
                return 0
            split = 1<<((w-1).bit_length()-1)
            return 1+cost(a,split)+cost(a+split,w-split)
        return [sum(cost(a,w) for a,w in path)<=t for path in paths]
    caches = [set(items[i] for i in range(len(items)) if mask&(1<<i)) for mask in range(1<<len(items))]
    for t in (0,1,3):
        avail = sorted([(len(s),by_archive(s,t)) for s in caches],key=lambda p:p[0])
        for w in range(n//2+1,n+1):
            observed = 0
            for keys in product((0,1),repeat=n):
                lists = [[i for i,k in enumerate(keys) if k==v] for v in (0,1)]
                actual = next(cost for cost,good in avail if feasible(lists,good,w-1))
                observed = max(observed,actual)
            low,high = wide_window(n,w-1,t)
            assert low<=observed<=high


def main():
    rng = Random(769)
    cases = 0
    for n in (0,3,7,15,23,29,31,47,63,127,239):
        for _ in range(20):
            alphabet = rng.randrange(1,8)
            keys = [rng.randrange(alphabet) for _ in range(n)]
            shift = rng.randrange(2)
            index = Ordering(keys,shift)
            lists = [[index.occ_id[k,p] for p in ps if p>0] for k,ps in index.by_key.items()]
            calendar = LabelledCalendar(index)
            for extra,t in product((0,1,3,7,10),(0,1,3)):
                actual = calendar.plan(n,extra,t)
                assert len(actual.sites)==brute(lists,actual,extra,t)
                assert len(actual.sites)<=len(schedule(n,extra,t).sites)
                assert feasible(lists,[actual.allows(i) for i in range(n)],extra)
                cases += 1
    for n in range(1,10):
        ragged_oracle(n)
    for h in (4,8,12,30,59):
        assert wide_window((1<<h)+1,1<<h,0)==(1,2)
    print(cases,'exact labeled-suffix optima and exhaustive small wide-window archive bounds')


if __name__ == '__main__':
    main()
