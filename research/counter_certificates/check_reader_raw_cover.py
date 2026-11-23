"""Enumerate whole-block purchases and forest cuts independently of the prefix cost recurrence."""

from functools import lru_cache
from itertools import product
from random import Random

from reader_raw_cover import RawCover,best_threshold,read_cover


def oracle(c,h,needed):
    # Choose a disjoint antichain of purchased raw blocks. If h>0 its true root must be derived.
    def acquisitions(node):
        yield node.full,frozenset(range(node.start,node.end)),frozenset([(node.start,node.end)])
        if node.left:
            for x,y in product(acquisitions(node.left),acquisitions(node.right)):
                yield x[0]+y[0],x[1]|y[1],x[2]|y[2]
        else:
            yield 0,frozenset(),frozenset()

    best=None
    for _,rows,blocks in acquisitions(c.root):
        if not (needed|set(range(h)))<=rows:
            continue
        @lru_cache(None)
        def priced(a,b,mode):
            v=c.root
            while v.start!=a or v.end!=b:
                v=v.left if b<=v.left.end else v.right
            if (a,b) in blocks:
                return v.full
            if mode=='body' and not any(a<=lo and hi<=b for lo,hi in blocks):
                return 1
            options=[]
            if v.left:
                options.append(1+priced(a,v.left.end,mode)+priced(v.right.start,b,mode))
            if mode=='root' and a>=h:
                hints=any(a<=lo and hi<=b for lo,hi in blocks)
                options.append(33+(priced(a,b,'body') if hints else 0))
            return min(options,default=10**9)
        price=priced(0,len(c.rows),'root' if h else 'body')
        best=price if best is None else min(best,price)
    return best


def check():
    checks=0
    for n in range(1,7):
        rng=Random(n)
        rows=[rng.randbytes(rng.randrange(1,90)) for _ in range(n)]
        for mask in range(1<<n):
            need={i for i in range(n) if mask>>i&1}
            c=RawCover(rows,need)
            fees=[]
            for h in range(n+1):
                assert c.cost(h)==oracle(c,h,need)
                data=read_cover(n,h,c.root.digest,c.encode(h))
                assert need|set(range(h))<=data.keys() and all(rows[i]==v for i,v in data.items())
                fees.append(c.cost(h))
                checks+=1
            assert fees==sorted(fees)
            deadlines=[rng.randrange(n+1) for _ in range(6)]
            req=[set(rng.sample(range(5),3)) for _ in deadlines]
            prices={i:rng.randrange(100) for i in range(5)}
            chosen,values=best_threshold(c,deadlines,req,prices)
            allcost=[c.cost(h)+sum(prices[i] for i in set().union(*(r for end,r in zip(deadlines,req) if end>h)))
                     for h in range(n+1)]
            assert values[chosen]==min(allcost)
    print(checks,'exact raw plans and 126 complete mixed-threshold instances passed')


if __name__=='__main__':
    check()
