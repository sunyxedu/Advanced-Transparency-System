"""Check a slot-bounded independent-root merge against exhaustive cuts and concrete signed roots."""

from collections import Counter
from functools import cache
from hashlib import sha256
from itertools import combinations
from random import Random

from catalog_splice_height import endpoint,refine_height
from macro_height_splice import certify,choose,macro_refine,verify_cut,verify_planner
from ordered_catalog_receipt import digest
from ordered_catalog_splice import coarsest,leaf,parent


class Shape:
    __slots__=('left','right','n','height','lo','hi')
    @property
    def head(self):
        return self

    def __init__(self,left,right=None):
        if right is None:
            self.n,self.height=1,0
            self.left=self.right=None
            self.lo=self.hi=left
        else:
            self.n=left.n+right.n
            self.height=1+max(left.height,right.height)
            self.left,self.right=left,right
            self.lo,self.hi=left.lo,right.hi


@cache
def shapes(n):
    if n==1:
        return (None,)
    return tuple((a,b) for k in range(1,n) for a in shapes(k) for b in shapes(n-k))


def realize(shape,indices):
    if shape is None:
        return Shape(next(indices))
    return Shape(realize(shape[0],indices),realize(shape[1],indices))


def sample_shape(points,cap,rng):
    if len(points)==1:
        return Shape(points[0])
    n=len(points)
    a=max(1,n-(1<<(cap-1)))
    b=min(n-1,1<<(cap-1))
    split=rng.choice([a,b,rng.randint(a,b)])
    return Shape(sample_shape(points[:split],cap-1,rng),sample_shape(points[split:],cap-1,rng))


def actual(t,side,m):
    nodes=[]
    def build(v):
        if v.n==1:
            p=side*m+len(nodes)
            key=v.lo.to_bytes(4,'big')
            h=sha256(b'true normalized row'+p.to_bytes(8,'big')).digest()
            nodes.append((key,p,h))
            return leaf(key,p,h)
        return parent(build(v.left),build(v.right))
    return build(t),nodes


def authentic(l,r):
    a,left=actual(l,0,l.n)
    b,right=actual(r,1,l.n)
    out,p,q,stats=certify(a,b)
    pins=(digest(a),digest(b))
    assert verify_cut(pins,p,expected=digest(out),cap=stats['limit'])==(digest(out),stats['pieces'])
    assert verify_planner(pins,q,expected=digest(out))==(digest(out),stats['pieces'],stats['phase'])
    truth=sorted(left+right)
    got=[]
    stack=[out]
    while stack:
        v=stack.pop()
        if v.head.n==1:
            got.append((*v.head.lo,v.head.body))
        else:
            stack.extend((v.right,v.left))
    assert got==truth
    base=coarsest(a,b)
    optimal=refine_height(base,stats['limit'])
    return {**stats,'optimal':len(optimal),'input_heights':[l.height,r.height]}


def one_exists(base,h):
    for i,(side,v) in enumerate(base):
        if v.n>1 and endpoint([*base[:i],(side,v.left),(side,v.right),*base[i+1:]])<=1<<h:
            return True
    return False


def exact_small():
    modes=Counter()
    direct=Counter()
    for m in (1,2,4):
        s=2*m
        for selected in combinations(range(s),m):
            other=sorted(set(range(s))-set(selected))
            for x in shapes(m):
                l=realize(x,iter(selected))
                for y in shapes(m):
                    r=realize(y,iter(other))
                    base=coarsest(l,r)
                    cut,detail=choose(l,r)
                    cap=s.bit_length()
                    assert endpoint(cut)<=1<<cap
                    phase='coarsest' if endpoint(base)<=1<<cap else 'one-extra' if one_exists(base,cap) else 'macro'
                    assert detail['phase']==phase
                    allcut,mac=macro_refine(l,r,base)
                    assert endpoint(allcut)<=1<<cap and sum(z.n for _,z in allcut)==s
                    assert mac['source_macros']<=mac['slot_budget'] and mac['dirty_macros']<=mac['runs']-2
                    modes[phase]+=1
                    direct[mac['repair']]+=1
    return modes,direct


def two_source(rng,m,runs):
    sides=[[],[]]
    for side,n in enumerate(((runs+1)//2,runs//2)):
        points=[0,*sorted(rng.sample(range(1,m),n-1)),m]
        sides[side]=[b-a for a,b in zip(points,points[1:])]
    output=[[],[]]
    cursor=0
    for j in range(runs):
        side=j%2
        count=sides[side][j//2]
        output[side].extend(range(cursor,cursor+count))
        cursor+=count
    return [sample_shape(p,m.bit_length(),rng) for p in output]


def random_search(limit):
    rng=Random(1689044)
    phases=Counter()
    repairs=Counter()
    fixtures={}
    for step in range(limit):
        m=1<<rng.choice([3,4,5,6,7])
        r=rng.randint(3,min(12,m*2))
        l,rr=two_source(rng,m,r)
        cut,info=choose(l,rr)
        phases[info['phase']]+=1
        if info['phase']=='macro':
            repairs[info['repair']]+=1
        if info['phase'] not in fixtures:
            fixtures[info['phase']]=authentic(l,rr)
        if info['phase']=='macro' and 'strict-loss' not in fixtures:
            old=coarsest(l,rr)
            exact=refine_height(old,info['limit'])
            if len(exact)<len(cut):
                fixtures['strict-loss']=authentic(l,rr)
        if 'strict-loss' in fixtures and len(fixtures)>=4 and step>=400:
            break
    return phases,repairs,fixtures


if __name__=='__main__':
    import json
    import sys
    a,b=exact_small()
    p,r,f=random_search(int(sys.argv[1]) if len(sys.argv)>1 else 20000)
    print(json.dumps(dict(exhaustive=a,unconditionally_applying_macro=b,targeted=p,macro_repairs=r,fixtures=f),indent=2))
