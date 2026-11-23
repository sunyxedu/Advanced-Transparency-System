"""Check exact mixed routing against every admissible cut on small trees and independent induced prefix shapes."""

from random import Random
from ct_balance_log import route
from mixed_name_patricia import Profile,Training
from traffic_treelet import evaluate


def topology(names,profile):
    entries=sorted((profile.address(v,k),k) for k,v in names.items())
    def make(a,b):
        if b-a==1:return entries[a][1]
        bit=(entries[a][0]^entries[b-1][0]).bit_length()-1
        middle=next(j for j in range(a+1,b) if entries[j][0]>>bit&1)
        return make(a,middle),make(middle,b)
    return make(0,len(entries)) if entries else None


def all_cuts(v,B):
    if v.left is None:
        yield []
        return
    yield [(v.start_bit,v.group>>(B-v.start_bit))]
    for a in all_cuts(v.left,B):
        for b in all_cuts(v.right,B):
            yield a+b


def audit():
    rng=Random(731);checked=0
    for trial in range(100):
        marks=set()
        while len(marks)<2+trial%11:
            marks.add(bytes(rng.randrange(65,72) for _ in range(rng.randrange(1,6))))
        names={route(k):k for k in marks}
        sig={k:rng.randrange(1,512) for k in names}
        for B in (0,8,32):
            for already in (False,True):
                t=Training(names,sig,B,preinstalled=already)
                choices=[]
                for cuts in all_cuts(t.tree,B):
                    p=Profile(B,cuts)
                    score,height,_=evaluate(topology(names,p),sig,pruned=not already)
                    choices.append((score,len(cuts),height))
                    checked+=1
                for h in [None,t.tree.hash_height]:
                    prof,price,depth=t.best(h)
                    assert (price,len(prof.starts),depth)==min(c for c in choices if h is None or c[2]<=h)
                    assert Profile.read(prof.encode()).digest==prof.digest
                    assert evaluate(topology(names,prof),sig,pruned=not already)[:2]==(price,depth)
                full=topology(names,Profile(B,[(0,0)]))
                def mass(v):
                    if type(v) is int:return 1,0
                    a,x=mass(v[0]);b,y=mass(v[1])
                    return a+b,x+y+a+b-1
                assert t.visits<=mass(full)[1]
    print(checked,'independent complete prefix cuts, observed-height optima, and meld work bounds')


if __name__=='__main__':
    audit()
