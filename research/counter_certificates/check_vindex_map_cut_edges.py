"""Exhaustives for the shared old-prefix cut, rolling genuine point transitions and unchanged hidden keys."""

from bisect import bisect_left
from hashlib import sha256
from random import Random

from ct_semantic_index import varint
from packed_digit_runs import require
import vindex_batch_map as m
from vindex_external_audit import verify_lookup


class Tree:
    def __init__(self,values):
        keys=sorted(values)
        self.nodes=[(m.EMPTY,None,None,None)]
        by={}
        stack=[(0,len(keys),None)] if keys else []
        while stack:
            a,b,complete=stack.pop()
            if b-a==1:
                k=keys[a]
                v=values[k]
                row=m.mpt_leaf(k,v),None,k,v
            elif complete is None:
                test=m.split(keys[a],keys[b-1])
                mid=bisect_left(keys,1,a,b,key=lambda k:m.bit(k,test))
                stack.extend(((a,b,(test,mid)),(mid,b,None),(a,mid,None)))
                continue
            else:
                test,mid=complete
                x,z=by[a,mid],by[mid,b]
                row=m.mpt_join(test,self.nodes[x][0],self.nodes[z][0]),test,x,z
            by[a,b]=len(self.nodes)
            self.nodes.append(row)
        self.root=by.get((0,len(keys)),0)

    def node(self,i):
        return self.nodes[i]

    def hash(self,i):
        return self.nodes[i][0]

    def point(self,k):
        if not self.root:
            return b''
        idx=self.root
        path=[]
        while self.node(idx)[1] is not None:
            _,b,a,z=self.node(idx)
            idx,sib=(z,a) if m.bit(k,b) else (a,z)
            path.append(varint(b)+self.hash(sib))
        _,_,old,val=self.node(idx)
        leaf=b'' if k==old else varint(len(old))+old+b' '+val
        return leaf+b''.join(reversed(path))


def choices(tree,i,updates):
    h,b,a,z=tree.node(i)
    out=[bytes([m.OPAQUE])+h]
    if b is None:
        out.append(bytes([m.PRESENT]) if a in updates else bytes([m.GUARD])+varint(len(a))+a+z)
    else:
        for x in choices(tree,a,updates):
            for y in choices(tree,z,updates):
                out.append(bytes([m.FORK])+varint(b)+x+y)
    return out


def rejected(f):
    try:f()
    except ValueError:return
    raise AssertionError('invalid native transition accepted')


def exercise():
    h=lambda v:sha256(v).digest()
    names=[b'!',b'.',b'!!',b'!0',b'X',b'Y',b'Xa',b'Xa0',b'1',b'##',b'x'*1000+b'~',b'x'*1000,b'~']
    rng=Random(861)
    brute=0
    for j in range(1700):
        available=names[:5] if j<300 else names
        original={k:h(k) for k in available if rng.randrange(2)}
        edits={k:(original.get(k),h(k+b'x')) for k in available if rng.randrange(3)==0}
        changes=[(k,*v) for k,v in sorted(edits.items())]
        old=Tree(original)
        claimed=Tree(original|{k:v for k,(_,v) in edits.items()})
        before,after=old.hash(old.root),claimed.hash(claimed.root)
        ready=m.Prepared(old)
        blind=m.cut(old,changes)
        short=ready.prove(changes)
        require(len(short)<=len(blind),'optimized range cut exceeded original point union')
        for w in (blind,short,ready.whole(changes)):
            require(m.apply(before,changes,w)==after,'actual whole canonical map disagrees')
        require(m.from_lookups(before,changes,[old.point(k) for k,_,_ in changes])==blind,'genuine point union changed old proof')
        if j<300 and changes and old.root:
            costs=[]
            for p in choices(old,old.root,edits):
                wire=m.MAGIC+p
                try:got=m.apply(before,changes,wire)
                except ValueError:continue
                require(got==after,'compatible native cut computed a different extension')
                costs.append(len(wire))
            require(min(costs)==len(short),'a literal old-prefix cut was cheaper')
            brute+=1
    state={k:h(k) for k in (b'A',b'B',b'X',b'Y')}
    tree=Tree(state)
    old=tree.hash(tree.root)
    public=[(b'Xa',None,h(b'new'))]
    unchecked=m.cut(tree,[(b'A!',None,h(b'new'))])
    rejected(lambda:m.apply(old,public,unchecked))
    wrong_untouched=Tree(state|{b'Xa':h(b'new'),b'B':h(b'unannounced')})
    verify_lookup(old,b'Xa',None,tree.point(b'Xa'))
    verify_lookup(wrong_untouched.hash(wrong_untouched.root),b'Xa',h(b'new'),wrong_untouched.point(b'Xa'))
    native=m.cut(tree,public)
    require(m.apply(old,public,native)!=wrong_untouched.hash(wrong_untouched.root),'point checks confused with unchanged table')
    for bad in (native+b'x',native[:-1],native.replace(bytes([m.OPAQUE]),b'\xff',1),m.MAGIC+bytes([m.OPAQUE])+old):
        rejected(lambda:m.apply(old,public,bad))
    for bad in ([(b' ',None,h(b'z'))],[(b'z'*1025,None,h(b'z'))],public*2,[(b'Xa',h(b'old'),h(b'new'))]):
        rejected(lambda:m.apply(old,bad,native))
    comb=Tree({b'x'*i:h(str(i).encode()) for i in range(1,1025)})
    c=[(b'x'*1024,h(b'1024'),h(b'new'))]
    proof=m.Prepared(comb).prove(c)
    require(m.apply(comb.hash(comb.root),c,proof)==m.point_apply(comb.hash(comb.root),*c[0],comb.point(c[0][0])),
            'long original discriminator path failed')
    print('1700 original map rebuilds,',brute,'exhaustive witness minima; deep actual keys and false unchanged-key tests')


if __name__=='__main__':
    exercise()
