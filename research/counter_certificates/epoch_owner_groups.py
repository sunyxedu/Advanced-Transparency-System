"""Mass-bounded, key-routed frozen slots and shared occurrence histories over real publications."""

from bisect import bisect_left
from dataclasses import dataclass

from epoch_owner_timing import hashed, slot_for, slots, word
from packed_digit_runs import require


EMPTY=hashed(b'EtMapNil',0)


@dataclass(frozen=True, slots=True)
class Group:
    ref: tuple
    left: object = None
    right: object = None
    value: bytes = b''


def singleton(p,value):
    require(p>=0 and word(value),'invalid genuine occurrence')
    return Group((1,p,p,hashed(b'EtMember',p,value)),value=value)


def combined(left,right):
    require(0<left[0] and 0<right[0] and left[2]<right[1],'bad chronology of a keyed interval')
    return (left[0]+right[0],left[1],right[2],hashed(b'EtGroup1',left,right))


def join(left,right):
    if left is None or right is None:
        return right if left is None else left
    return Group(combined(left.ref,right.ref),left,right)


def per_epoch(rows):
    if len(rows)==1:
        return singleton(*rows[0])
    m=len(rows)//2
    return join(per_epoch(rows[:m]),per_epoch(rows[m:]))


def prove_window(group,lo,hi):
    count,first,last,_=group.ref
    if last<lo or hi<=first:
        return None
    if count==1:
        return group.value
    return (group.left.ref,group.right.ref,prove_window(group.left,lo,hi),prove_window(group.right,lo,hi))


def read_window(ref,lo,hi,proof):
    out=[]
    def visit(expected,body):
        count,first,last,h=expected
        require(0<count<=last-first+1 and first>=0 and word(h),'invalid occurrence summary')
        if last<lo or hi<=first:
            require(body is None,'unused hidden contents')
        elif count==1:
            require(first==last and word(body) and singleton(first,body).ref==tuple(expected),'wrong raw leaf')
            out.append((first,body))
        else:
            l,r,lp,rp=body
            require(combined(l,r)==tuple(expected),'wrong occurrence interval')
            visit(l,lp)
            visit(r,rp)
    if ref is not None:
        visit(ref,proof)
    else:
        require(proof is None,'fabricated absent history')
    return out


def refhash(ref):
    return hashed(b'EtValue1',ref)


def nodehash(key,value,left,right):
    return hashed(b'EtSearch',key,value,left,right)


class Map:
    def __init__(self,rows):
        # Unnormalized half-mixture of ID mass and uniform mass also bounds
        # worst accepted honest query depth by log(number of local IDs)+O(1).
        rows=sorted(rows)
        mass=sum(w for _,_,w in rows)
        self.mass=mass
        prefix=[0]
        for _,_,w in rows:
            prefix.append(prefix[-1]+len(rows)*w+mass)
        self.nodes={}
        def build(a,b):
            if a==b:
                return EMPTY
            mid=(prefix[a]+prefix[b]+1)//2
            pivot=bisect_left(prefix,mid,a+1,b+1)-1
            key,group,_=rows[pivot]
            left=build(a,pivot)
            right=build(pivot+1,b)
            hv=nodehash(key,refhash(group.ref),left,right)
            self.nodes[hv]=(key,group,left,right)
            return hv
        self.root=build(0,len(rows))

    def lookup(self,q):
        node=self.root
        proof=[]
        while node!=EMPTY:
            key,group,l,r=self.nodes[node]
            if key==q:
                return group, (proof,(group.ref,l,r))
            go_left=q<key
            proof.append((key,refhash(group.ref),r if go_left else l))
            node=l if go_left else r
        return None,(proof,None)


def read_lookup(root,q,packet):
    steps,terminal=packet
    lo,hi=None,None
    for key,content,side in steps:
        require(key!=q and (lo is None or lo<key) and (hi is None or key<hi) and word(content) and word(side),
                'unsearchable key route')
        if q<key:
            hi=key
        else:
            lo=key
    if terminal is None:
        h,answer=EMPTY,None
    else:
        answer,l,r=terminal
        require(word(l) and word(r) and len(answer)==4,'bad matching group')
        h=nodehash(q,refhash(answer),l,r)
    for key,content,side in reversed(steps):
        h=nodehash(key,content,h,side) if q<key else nodehash(key,content,side,h)
    require(h==root,'wrong original bucket value')
    return tuple(answer) if answer is not None else None


@dataclass(frozen=True)
class Catalogue:
    scale: int
    weights: dict
    groups: dict
    salt: bytes
    maps: tuple
    tries: int


class Builder:
    """Static proof oracle retaining all local maps for the explicit direct control."""
    def __init__(self,epochs,seed):
        self.epochs=epochs
        self.seed=seed
        self.by_interval={}

    def at(self,e,s):
        if (e,s) in self.by_interval:
            return self.by_interval[e,s]
        require(e>=s>0 and e<=len(self.epochs) and not e%s,'invalid disclosed source interval')
        if s==1:
            groups={q:per_epoch(rows) for q,rows in self.epochs[e-1].items()}
            scale=1 << (max(1,len(groups))-1).bit_length()
            weights=dict.fromkeys(groups,1)
        else:
            l,r=self.at(e-s//2,s//2),self.at(e,s//2)
            scale=max(l.scale,r.scale)
            groups={q:join(l.groups.get(q),r.groups.get(q)) for q in l.groups.keys()|r.groups.keys()}
            weights={q:min(scale,l.weights.get(q,0)*(scale//l.scale)+r.weights.get(q,0)*(scale//r.scale))
                     for q in groups}
        k=slots(s)
        tries=0
        while True:
            salt=b'' if s==1 else hashed(b'EtSalt01',self.seed,e,s,tries)
            bins=[[] for _ in range(k)]
            loads=[0]*k
            for key,g in groups.items():
                i=0 if k==1 else slot_for(salt,key,s)
                bins[i].append((key,g,weights[key]))
                loads[i]+=weights[key]
            tries+=1
            if max(loads)<=8*(s.bit_length()**2)*scale:
                break
        result=Catalogue(scale,weights,groups,salt,tuple(map(Map,bins)),tries)
        self.by_interval[e,s]=result
        return result


def owner_truth(epochs,e,s):
    """Independently recover one expected owner head from that owner's original dated positions."""
    current={t:per_epoch(rows) for t,rows in epochs.items() if e-s<t<=e}
    width=1
    while width<s and current:
        nxt={}
        for end,g in sorted(current.items()):
            parent=((end+2*width-1)//(2*width))*(2*width)
            nxt[parent]=join(nxt.get(parent),g)
        current=nxt
        width*=2
    return current.get(e)


def check_owner(root, key, proof, expected, span, original_epoch_rows):
    require(original_epoch_rows>0 and expected is not None,'invalid owner row budget')
    max_steps=(32*(span.bit_length()**2)*original_epoch_rows).bit_length()+1
    require(len(proof[0])<=max_steps,'owner search exceeds its approved original budget')
    require(read_lookup(root,key,proof)==expected.ref,'owner history or first claim differs')
