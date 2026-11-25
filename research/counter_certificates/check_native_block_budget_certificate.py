"""Check exact integer dual certificates, unsupported hard budgets and reconstruction at ties."""

from random import Random
from check_native_complete_block_cache import chronology
from native_complete_block_cache import optimum
from native_block_budget_certificate import hard
from native_point_cache_gain import Jobs
from native_block_slack import exact


def main():
    rng=Random(5318);full=gap=tied=0
    for n in range(2,17):
        for dates in ([n],list(range(1,n+1)),sorted({n,*range(2,n,3)})):
            ch,roots,_=chronology(dates)
            for weights in (None,[rng.randrange(1,4) for _ in ch]):
                j=Jobs(ch,roots,weights=weights,scale_points=True)
                free=set(roots)
                for k in range(min(8,n)):
                    expected,_=optimum(j,k,prepaid=free)
                    upper,s,lower,stats=hard(j,k,free)
                    assert lower<=expected<=upper and j.cost(free|s)==upper and len(s)<=k
                    if lower==upper:full+=1
                    else:
                        gap+=1
                        result,keep,proof,stats=exact(j,k,free)
                        assert result==expected==proof==j.cost(free|keep) and len(keep)==k
                        assert int(stats['exact_excess'])>0
                    tied+=int('ancestor_contexts' in stats)
    assert gap and tied
    print(full,"exact hard quotas,",gap,"certified gaps,",tied,"exact tie-support checks")
if __name__=='__main__':main()
