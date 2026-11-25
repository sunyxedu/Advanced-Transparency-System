"""Independently price all intermediate shapes and test disclosures at each of the two actual roots."""

from itertools import combinations, product
from hashlib import sha256
from random import Random

from check_ordered_catalog_splice import cuts, shapes
from next_catalog_splice import causal, solve
from ordered_catalog_receipt import digest,merge_packet,proposed_packet,verify_merge,verify_proposed
from ordered_catalog_splice import balanced,coarsest,leaf,parent,splice
from packed_digit_runs import require


def brute(a,b,c):
    best = float('inf')
    for left,right in product(cuts(a),cuts(b)):
        items = sorted(left+right,key=lambda x:x.head.lo)
        if any(x.head.hi >= y.head.lo for x,y in zip(items,items[1:])):
            continue
        for layout in shapes(items):
            # The second coarsest cover is independently reconstructed by testing all old cut ranges.
            def splits(v,others):
                if any(v.head.lo < z < v.head.hi for z in others):
                    return 1+splits(v.left,others)+splits(v.right,others)
                return 0
            def coordinates(v):
                return [v.head.lo] if v.head.n == 1 else coordinates(v.left)+coordinates(v.right)
            count = len(items)+splits(layout,coordinates(c))+splits(c,coordinates(layout))
            best = min(best,count)
    return best


def verify(a,b,c,*,exhaustive):
    first,last,p1,p2,cost = solve(a,b,c)
    wire = proposed_packet(a,b,p1,first)
    root,_ = verify_proposed([digest(a),digest(b)],wire,result=digest(first),height=first.head.height)
    verify_merge([root,digest(c)],merge_packet(first,c,p2),result=digest(last))
    if exhaustive:
        require(cost['total_joins'] == brute(a,b,c),'two-issuance optimum differs from enumerating every first layout')
    greedy,one = splice(a,b)
    _,two = splice(greedy,c)
    online,first_online = causal(a,b)
    verify_proposed([digest(a),digest(b)],proposed_packet(a,b,first_online,online),result=digest(online))
    _,next_online = splice(online,c)
    require(2*(len(first_online)+len(next_online)-4) <= 3*(cost['total_joins']-2),
            'more than three halves of the minimum old-source and intermediate splits')
    return cost['total_joins'],len(one)+len(two)-2,first.head.height-greedy.head.height,len(p1)-len(one)


def run():
    ls = [leaf(b'x',i,sha256(bytes([i])).digest()) for i in range(16)]
    count = saved = changed = 0
    for n in range(3,7):
        for left_size in range(1,n-1):
            for left in combinations(range(n),left_size):
                spare = [i for i in range(n) if i not in left]
                for right_size in range(1,len(spare)):
                    for right in combinations(spare,right_size):
                        lists = [[ls[i] for i in left],[ls[i] for i in right],[ls[i] for i in spare if i not in right]]
                        for a,b,c in product(*(shapes(z) for z in lists)):
                            opt,g,h,prep = verify(a,b,c,exhaustive=True)
                            require(opt <= g and h <= 2,'dominated two-stage optimum')
                            count += 1
                            saved += int(opt < g)
                            changed += int(prep > 0)
    a = parent(ls[0],parent(parent(ls[3],ls[4]),ls[7]))
    b,c = parent(ls[2],ls[5]),parent(ls[1],ls[6])
    require(verify(a,b,c,exhaustive=True)[2] == 2,'missing tight height-overhead witness')
    # The two refinements needed by opposite future gaps are mutually exclusive before the new source arrives.
    a,b = parent(ls[0],ls[4]),ls[2]
    futures = [verify(a,b,ls[i],exhaustive=True) for i in (1,3)]
    require(sorted((k,l) for k,l,_,_ in futures) == [(4,4),(4,5)],'wrong causal choice price')
    rnd = Random(583)
    for _ in range(1000):
        buckets = [[],[],[]]
        for v in ls:
            buckets[rnd.randrange(3)].append(v)
        if all(buckets):
            verify(*(balanced(z) for z in buckets),exhaustive=False)
    print(dict(exhaustive=count,strict_improvements=saved,voluntary_early_splits=changed,
               near_and_far_joins=[z[:2] for z in futures]))


if __name__ == '__main__':
    run()
