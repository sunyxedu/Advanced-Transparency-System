"""Cross-check permanent markers, genuine old lattice-independent row seals, and exact ordered gaps."""

from hashlib import sha256
from random import Random

from adaptive_incidence_master import EMPTY_MASTER,MARKER,apply,lookup,prove_point,read_point
from external_prefix_caps import decode,encode
from incidence_directory import key_id
from packed_digit_runs import require


def reject(call):
    try:call()
    except (ValueError,AssertionError,IndexError,TypeError):return
    raise ValueError("accepted invalid registered master operation")


def row(k,g):
    return [key_id(k),g,2*g,sha256(g.to_bytes(4,"big")+k).digest()]


def check():
    rng=Random(3891);rounds=points=0
    for _ in range(90):
        count=0;root=EMPTY_MASTER;old=None;ref={}
        for e in range(16):
            keys=sorted(rng.sample([str(x).encode() for x in range(45)],rng.randrange(1,11)))
            commands=[]
            for k in keys:
                prev=ref.get(k)
                if prev==MARKER:continue
                nxt=(row(k,1) if prev is None else None if rng.randrange(3)==0 else row(k,prev[1]+1))
                commands.append((k,prev,nxt))
                ref[k]=MARKER if nxt is None else nxt
            after,t,w,c=apply(count,root,commands,old_tree=old)
            verified,absent,_,work=apply(count,root,commands,wire=w)
            require(verified==after and absent is None and c["count"]==work["count"]==len(ref),"wrong state")
            for k in [*rng.sample(list(ref),min(5,len(ref))),b"!!",b"~",b"2.9"]:
                answer=read_point(len(ref),after,k,prove_point(t,k))
                require(answer==lookup(t,k)==ref.get(k),"wrong occupied or absent old slot");points+=1
            root,old,count=after,t,len(ref);rounds+=1
    a,b=b"aa",b"zz";start=[(a,None,row(a,1)),(b,None,row(b,1))]
    r,t,_,_=apply(0,EMPTY_MASTER,start)
    birth=[(b"mm",None,row(b"mm",1))]
    next_r,new,w,_=apply(2,r,birth,old_tree=t)
    tag,names,cut=decode(w)
    hidden=[2,cut[1],[1,t.right.cached]]
    reject(lambda:apply(2,r,birth,wire=encode([tag,names,hidden])))
    changed=[(a,row(a,1),None)]
    r2,t2,p,_=apply(2,r,changed,old_tree=t)
    require(read_point(2,r2,a,prove_point(t2,a))==MARKER,"new marker unavailable")
    reject(lambda:apply(2,r2,[(a,None,row(a,2))],old_tree=t2))
    reject(lambda:apply(2,r2,[(a,row(a,1),row(a,2))],old_tree=t2))
    reject(lambda:apply(2,r2,[(b,row(b,9),None)],old_tree=t2))
    reject(lambda:apply(2,r,[(a,None,row(a,1))],old_tree=t))
    reject(lambda:apply(3,r,changed,wire=p))
    reject(lambda:read_point(2,r,b"aa",prove_point(t,b"mm")))
    reject(lambda:read_point(2,r,b"zz",prove_point(t2,b"zz")))
    reject(lambda:apply(2,r,[(a,row(a,1),row(b,2))],old_tree=t))
    print("verified original batches",rounds,"independent point results",points,"negative cases",9)


if __name__=="__main__":check()
