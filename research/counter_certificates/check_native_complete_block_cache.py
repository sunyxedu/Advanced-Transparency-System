"""Enumerate true irregular RFC cut calendars and all competing aligned-cache choices."""

from fractions import Fraction
from functools import lru_cache
from itertools import combinations
from native_complete_block_cache import forest_problem,optimum
from native_point_cache_gain import Jobs
from rank_page_cover import split_size


def chronology(dates):
    ch=[];addr=[]
    @lru_cache(None)
    def get(a,n):
        cs=() if n==1 else (get(a,split_size(n)),get(a+split_size(n),n-split_size(n)))
        i=len(ch);ch.append(cs);addr.append((a,n));return i
    roots=[get(0,v) for v in dates]
    return ch,roots,addr


def main():
    count=0
    for last in range(2,10):
        for dates in ([last],[1,last],list(range(1,last+1)),sorted({last,*range(1,last,3)})):
            ch,roots,positions=chronology(dates)
            for width in (1,3):
                job=Jobs(ch,roots,width,exact=True,distinct=(width==3))
                aligned,_,_,_,_=forest_problem(job)
                assert aligned==[w&(w-1)==0 and a%w==0 for a,w in positions]
                for leaves in (False,True):
                    possible=[i for i,x in enumerate(aligned) if x and (leaves or ch[i])]
                    for k in range(min(3,len(possible))+1):
                        value,retained=optimum(job,k,leaves=leaves)
                        brute=min(job.cost(set(t)) for t in combinations(possible,k))
                        assert value==brute and len(retained)<=k
                        count+=1
    print(count,"full calendar, budget, leaf-pricing and native-batch exact placement optima verified")


if __name__=='__main__':main()
