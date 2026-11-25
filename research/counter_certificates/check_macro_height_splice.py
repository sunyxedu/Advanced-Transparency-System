"""Check a slot-bounded independent-root merge against exhaustive cuts and concrete signed roots."""

from collections import Counter
from functools import cache
from hashlib import sha256
from itertools import combinations
from random import Random

from catalog_splice_height import endpoint,refine_height,try_refine_height
from macro_height_splice import certify,choose,macro_refine,retained_target,verify_cut,verify_planner
from ordered_catalog_receipt import digest,verify_merge,verify_proposed
from ordered_catalog_splice import assemble,coarsest,leaf,parent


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
    smallest,num,method=retained_target(pins,q,out)
    reader=verify_proposed if method=='explicit' else verify_merge
    assert reader(pins,smallest,result=digest(out),height=stats['limit'])[0]==digest(out)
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
    return {**stats,'optimal':len(optimal),'input_heights':[l.height,r.height],
            'remaining_pieces_in_target':num,'target_frontier_encoding':method,'target_frontier_bytes':len(smallest)}


def reject(check):
    try:
        check()
    except ValueError:
        return
    raise AssertionError('accepted a different catalogue, budget, or incomplete planner opening')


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


def four_to_three():
    def balanced(nodes):
        if len(nodes)==1:
            return nodes[0]
        m=len(nodes)//2
        return Shape(balanced(nodes[:m]),balanced(nodes[m:]))
    def make(points):
        blocks=[]
        for a in range(0,len(points),16):
            xs=[Shape(p) for p in points[a:a+16]]
            blocks.append(Shape(xs[0],balanced(xs[1:])))
        return balanced(blocks)
    old=make([*range(8),*range(24,2064)]),make([*range(8,24),*range(2064,4096)])
    roots=[actual(v,i,2048)[0] for i,v in enumerate(old)]
    base=coarsest(*roots)
    pieces,detail=macro_refine(*roots,base)
    root=assemble([v for _,v in pieces])
    from ordered_catalog_receipt import merge_packet
    proof=merge_packet(*roots,pieces)
    assert verify_cut(tuple(map(digest,roots)),proof,expected=digest(root),cap=13)==(digest(root),len(pieces))
    assert detail['source_macros']==detail['slot_budget']==256 and detail['initial_slots']==257
    assert detail['deficit']==1 and detail['repair']=='four-to-three'
    chosen,semantic,replay,choice=certify(*roots)
    assert digest(chosen)==digest(root) and semantic==proof and choice['phase']=='macro'
    assert verify_planner(tuple(map(digest,roots)),replay,expected=digest(root))==(digest(root),len(pieces),'macro')
    pins=tuple(map(digest,roots))
    reject(lambda:verify_cut(pins,proof,expected=digest(root),cap=12))
    reject(lambda:verify_cut((bytes(32),pins[1]),proof,expected=digest(root),cap=13))
    reject(lambda:verify_planner(pins,replay,expected=bytes(32)))
    reject(lambda:verify_planner(pins,semantic,expected=digest(root)))
    smaller,num,method=retained_target(pins,replay,root)
    assert (verify_proposed if method=='explicit' else verify_merge)(pins,smaller,result=digest(root),height=13)[0]==digest(root)
    minimum=try_refine_height(base,13,8)
    return dict(**detail,coarsest=len(base),height=root.head.height,pieces=len(pieces),policy_phase=choice['phase'],
                certificate_bytes=len(proof),replay_bytes=len(replay),rejections=4,optimal=len(minimum) if minimum is not None else None,
                remaining_pieces_in_target=num,target_frontier_encoding=method,target_frontier_bytes=len(smaller))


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
    print(json.dumps(dict(exhaustive=a,unconditionally_applying_macro=b,targeted=p,macro_repairs=r,fixtures=f,
                          dedicated_four_to_three=four_to_three()),indent=2))
