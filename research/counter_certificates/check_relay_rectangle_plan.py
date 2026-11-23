"""Compare returned block width to an exhaustive subsequence oracle and exercise adversarial rotations."""

from itertools import combinations, permutations
from random import Random
from relay_rectangle_plan import at_depth,chain


def optimum(ranks):
    n=len(ranks);opt=[0]*(n+1)
    for mask in range(1,1<<n):
        vs=[ranks[i] for i in range(n) if mask>>i&1]
        for w in range(1,len(vs)+1):
            if len(vs)%w:continue
            blocks=[vs[i:i+w] for i in range(0,len(vs),w)]
            if all(max(a)<min(b) for a,b in zip(blocks,blocks[1:])) or all(min(a)>max(b) for a,b in zip(blocks,blocks[1:])):
                k=len(blocks);opt[k]=max(opt[k],w)
    return opt


def main():
    rng=Random(89);profiles=0
    for n in range(1,10):
        cases=list(permutations(range(n))) if n<=5 else [rng.sample(range(n),n) for _ in range(30)]
        for ranks in cases:
            opt=optimum(ranks)
            for k in range(1,n+1):
                result=at_depth(ranks,k)
                w=result[0] if result else 0
                assert (opt[k]+3)//4<=w<=opt[k],(ranks,k,w,opt[k])
                profiles+=1
            for width in range(1,n+1):
                _,s,boxes,_=chain(ranks,width,step=width)
                assert len(s)==len(boxes)*width
                for k,val in enumerate(opt):
                    if k and val>=8*width-7:assert len(boxes)>=k
    print(dict(exact_depth_profiles=profiles))


if __name__=='__main__':main()
