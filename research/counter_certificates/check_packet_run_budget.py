"""Compare every small optimum to all placements and to genuine position openings."""

from itertools import combinations

from check_packet_runs import prices
from packet_run_budget import optimal


def check():
    solved = 0
    for h in range(1,16):
        for r in range(1,h+1):
            cost,bases = optimal(h,r)
            expected = float("inf")
            for partial in combinations(range(1,h),r-1):
                points = (0,)+partial+(h,)
                alternative = sum(((1 << (v-u))-1)*(1+u) for u,v in zip(points,points[1:]))
                expected = min(expected,alternative)
            assert cost == expected
            assert len(bases)==r and sum(a.bit_length()-1 for a in bases)==h
            if h<=8:
                assert prices(tuple(a.bit_length()-1 for a in bases))[0]==cost
            solved += 1
    return solved


if __name__ == "__main__":
    print("exhaustively optimized geometries",check())
    for h,r in ((12,3),(30,4),(64,8)):
        print("capacity bits, scales, optimum and bases",h,r,optimal(h,r))
