"""Cross-check exact prices, cardinality-optimal placements, and supported historical costs."""

from fractions import Fraction
from itertools import combinations
from random import Random
from check_native_complete_block_cache import chronology
from native_complete_block_cache import optimum
from native_block_price import priced
from native_point_cache_gain import Jobs


def main():
    tests=0;rng=Random(9359)
    for end in range(1,27):
        ch,roots,locations=chronology(sorted({end,1,*rng.sample(range(1,end+1),min(end,5))}))
        ws=[rng.randrange(8) for _ in ch]
        for width in (1,3):
            job=Jobs(ch,roots,width,distinct=width==3,exact=True,weights=ws)
            for allowed in (True,False):
                prepaid={u for u in roots if rng.randrange(3)==0}
                bounds={}
                for price in (0,Fraction(1,7),Fraction(13,8),6,24,100):
                    av,a,_=priced(job,price,leaves=allowed,prepaid=prepaid)
                    bv,b,_=priced(job,price,leaves=allowed,compact=False,prepaid=prepaid)
                    assert a==b and av==bv
                    s=len(a)
                    if s not in bounds:bounds[s]=optimum(job,s,leaves=allowed,prepaid=prepaid)[0]
                    assert av==bounds[s]
                    assert all(c>=av+price*(s-k) for k,c in bounds.items())
                    tests+=1
                costs=[Fraction(rng.randrange(15),3) for _ in ch]
                av,a,_=priced(job,0,leaves=allowed,prepaid=prepaid,tariffs=costs)
                bv,b,_=priced(job,0,leaves=allowed,prepaid=prepaid,tariffs=costs,compact=False)
                assert a==b and av==bv
    print(tests,"distinct- and single-position priced optima agree in both solvers and with exact budget optima")


if __name__=='__main__':main()
