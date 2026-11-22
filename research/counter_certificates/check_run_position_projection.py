"""Exhaustively cross-check positional authentication on all native groups of a small raw universe."""

from itertools import combinations

from ct_cold_disclosure import TreeHash
import nested_postings as hist
from run_position_projection import Work,decode,forced,reveal


def main():
    cases=0
    for n in range(1,13):
        for ps in combinations(range(12),n):
            g=hist.Group()
            for p in ps:g.append(hist.Node.single(p,TreeHash.leaf(str(p).encode())))
            node=g.root()
            packet=reveal(node)
            cost=Work()
            runs=decode(node.ref,packet,cost)
            assert tuple(i for a,b in runs for i in range(a,b+1))==ps
            assert (not packet)==forced(ps[0],ps[-1],n)
            assert cost.cuts==cost.forks+bool(cost.forks)
            assert cost.forks<=(n+1)//2-1 and cost.forks<=max(0,len(runs)-1)*(n-1).bit_length()
            assert len(packet)==32*cost.cuts+cost.coordinates
            if packet:
                for other in (packet[:-1],packet+b'\0',packet[:-1]+bytes([packet[-1]^1])):
                    try:decode(node.ref,other)
                    except (ValueError,IndexError): pass
                    else:raise AssertionError('altered original group projection accepted')
            cases+=1
    print(cases,'exact original group projections checked')


if __name__=='__main__': main()
