"""Compare all old ragged budgets to exhaustive suffix caches and actual unmodified inclusion paths."""

from itertools import combinations,product

from ct_cold_disclosure import TreeHash
from historical_successor_peaks import HistoricalPaths,schedule
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion


def minimum(widths,extra,joins):
    # One key with all guards present. A run of w inaccessible positions is a real failing query.
    p = len(widths)
    choices = tuple(range(1,p-1))
    for k in range(len(choices)+1):
        for sites in combinations(choices,k):
            gap = 0
            for i,w in enumerate(widths):
                need = max(0,p-i-2)
                if any(0 <= need-x <= joins for x in (0,*sites)):
                    gap = 0
                else:
                    gap += w
                if gap > extra:
                    break
            else:
                return k


def main():
    counts = 0
    for n in (*range(513),997,1023,2047,4095,8191,32767):
        for extra in set([0,1,2,3,4,6,7,8,11,16,23,n//3,max(0,n-1),n]):
            for t in range(5):
                state = schedule(n,extra,t)
                assert len(state.sites) == minimum(state.widths,extra,t)
                counts += 1
    tree = Directory(TreeHash,True)
    for i in range(130):
        tree.append_leaf(TreeHash.leaf(i.to_bytes(2,'big')))
    final = tree.at(tree.count)
    def perfect(a,w):
        assert w > 0 and w & (w-1) == 0 and a%w == 0
        return final.subroot(a,w)
    checked = 0
    for extra,t in product((0,1,2,4,7,13,37),(0,1,3)):
        archive = HistoricalPaths(range(131),extra,t,perfect)
        assert len(archive.saved) == sum(len(archive.plan(n).sites) for n in archive.calendar)
        archive = HistoricalPaths(range(131),extra,t,perfect,saved=archive.dump())
        for n in archive.calendar:
            state = archive.plan(n)
            old = tree.at(n)
            for p in range(n):
                if not state.allows(p):
                    continue
                path,work = archive.at(n,p)
                assert path == inclusion_path(old,p) and work <= t
                verify_inclusion(n,p,perfect(p,1),old.root,path)
                checked += 1
    print(counts,'exact finite minima and',checked,'old native inclusion paths')


if __name__ == '__main__':
    main()
