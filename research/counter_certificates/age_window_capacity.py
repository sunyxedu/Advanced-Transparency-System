"""Exact prefix-tree feasibility for one-key age-dependent interval budgets under a common covering root."""

from pascal_range_index import exact_height


def next_weight(lo,bits,weight):
    """First fixed-width word >=lo having the stated Hamming weight, or the past-end sentinel."""
    end=1<<bits
    if lo>=end:
        return end
    if lo.bit_count()==weight:
        return lo
    for j in range(bits):
        if not (lo>>j)&1:
            prefix=(lo>>(j+1))<<1|1
            remaining=weight-prefix.bit_count()
            if 0<=remaining<=j:
                return (prefix<<j)+((1<<remaining)-1)
    return end


def advance(front,old_width,width):
    """For each last weight retain only the earliest possible unused lexicographic boundary."""
    out=[]
    cutoff=1<<width
    scale=width-old_width
    least=(1<<old_width)+1
    for weight in range(width+1):
        if weight<len(front):
            least=min(least,front[weight])
        lo=least<<scale if scale>=0 else (least+(1<<(-scale))-1)>>(-scale)
        word=next_weight(lo,width,weight)
        out.append(word+1 if word<cutoff else cutoff+1)
    return out


def feasible(budgets):
    front=[0]
    width=0
    for bound in budgets:
        front=advance(front,width,bound)
        if min(front)>1<<bound:
            return False
        width=bound
    return True


def single_slack(n):
    caps=[exact_height(i) for i in range(1,n+1)]
    low,high=0,max(caps,default=0)
    while low<high:
        mid=(low+high)//2
        if feasible((h+mid for h in caps)):
            high=mid
        else:
            low=mid+1
    return low


def minimum_consecutive_menu(n,slack=0):
    """Longest feasible next age block is optimal among menus assigning consecutive heads to one covering tree."""
    cap=[0]+[exact_height(i)+slack for i in range(1,n+1)]
    result=[]
    first=1
    while first<=n:
        front=[0]
        width=0
        for i in range(1,n+1):
            bound=cap[max(first,i)]
            current=advance(front,width,bound)
            if min(current)>1<<bound:
                break
            front=current
            width=bound
        else:
            i=n+1
        assert i>first
        result.append((first,i-1))
        first=i
    return result


def check():
    from check_binary_batch_optimum import shapes
    from check_pascal_range_index import turns
    from random import Random
    rng=Random(132)
    tested=0
    for n in range(1,10):
        possibilities=[]
        for tree in shapes(n):
            maximum=0
            row=[]
            for l,r in turns(tree):
                maximum=max(maximum,r);row.append(maximum+l)
            possibilities.append(row)
        for _ in range(50):
            budgets=[rng.randrange(1,7) for i in range(n)]
            assert feasible(budgets)==any(all(x<=y for x,y in zip(cost,budgets,strict=True)) for cost in possibilities)
            tested+=1
        assert single_slack(n)==min(max(max(0,v-exact_height(j+1)) for j,v in enumerate(row)) for row in possibilities)
    for bits in range(9):
        for lo in range((1<<bits)+1):
            for w in range(bits+1):
                assert next_weight(lo,bits,w)==next((x for x in range(lo,1<<bits) if x.bit_count()==w),1<<bits)
    return tested


if __name__=='__main__':
    import argparse,json
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('test','measure'))
    a=p.parse_args()
    if a.action=='test':
        print(json.dumps(dict(deadline_vectors=check())))
    else:
        nvals=(32,77,256,765,1024,4096,18170)
        print(json.dumps({n:dict(single_root_extra=single_slack(n),minimum_consecutive={v:minimum_consecutive_menu(n,v) for v in (0,1,2)})
                          for n in nvals},sort_keys=True))
