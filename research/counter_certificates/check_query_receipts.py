"""Compare the shared receipt decision with all subsets of queries."""
from itertools import product
from random import Random
from query_receipts import choose


if __name__=="__main__":
    rng=Random(65)
    count=0
    for n in range(9):
        for _ in range(64):
            a=[rng.randrange(35) for _ in range(n)]
            b=[rng.randrange(35) for _ in range(n)]
            fee=rng.randrange(40)
            result,picks=choose(a,b,fee)
            truth=min((fee if any(mask) else 0)+sum(y if use else x for x,y,use in zip(a,b,mask,strict=True))
                      for mask in product((False,True),repeat=n))
            assert result==truth==sum(b[i] if i in picks else a[i] for i in range(n))+(fee if picks else 0)
            count+=1
    print("exhaustive optional-receipt choices",count)
