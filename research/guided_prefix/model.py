"""Proof-guided shared cuts authenticated by prefix-size commitments.

Stop bits are verified through both closing roots, not trusted as statements
that two public tree shapes are equal. Bare digest-only branch hashes are
insufficient for this rule; subtree split sizes must remain authenticated.
"""
from dataclasses import asdict, dataclass
from pathlib import Path
import shape

crypto=shape.base.imported('guided_prefix_crypto',Path(__file__).resolve().parent.parent/'prefix_sizes/model.py')
Profile,prior=shape.Profile,shape.base.prior


def pack(bits):
    result=bytearray((len(bits)+7)//8)
    for i,bit in enumerate(bits):
        assert bit in (0,1)
        result[i//8] |= bit << (7-i%8)
    return bytes(result)


@dataclass(frozen=True)
class Proof:
    digests: tuple=()
    flags: bytes=b''

    def logical_bytes(self):
        return 8+48*len(self.digests)+len(self.flags)


def plan(m,n,profile,kind,count,flags):
    assert 0 < m < n and 2 <= count <= n
    assert len(flags) <= (2*count-1+7)//8
    f=shape.Factory(profile)
    old,new=f.root(m,kind),f.root(n,kind)
    a,b,cut,labels=[old],[new],[],{}
    used,splits=0,0
    while a:
        assert b
        x,y=a[-1],b[-1]
        assert x.start==y.start
        reuse=False
        if x.size==y.size:
            assert used < 8*len(flags)
            reuse=bool((flags[used//8] >> (7-used%8)) & 1)
            used+=1
        if reuse:
            assert len(cut)<count
            labels[x]=labels[y]=len(cut)
            cut.append((x.start,x.end))
            a.pop(); b.pop()
        else:
            assert splits < 2*count-2
            target=a if x.size>=y.size else b
            target.extend(reversed(target.pop().children()))
            splits+=1
    prefix=len(cut)
    for node in reversed(b):
        labels[node]=len(cut)
        cut.append((node.start,node.end))
    assert len(cut)==count
    assert len(flags)==(used+7)//8
    if used%8:
        assert flags[-1] & ((1 << (8-used%8))-1)==0
    assert used <= 2*prefix-1
    at=0
    for start,end in cut:
        assert start==at < end
        at=end
    assert at==n and cut[prefix-1][1]==m

    def program(root,begin,end):
        out,cursor,todo=[],begin,[(root,False)]
        while todo:
            node,finish=todo.pop()
            if finish:
                out.append(len(node.saved))
            elif node in labels:
                assert labels[node]==cursor < end
                cursor+=1; out.append(0)
            else:
                assert node.saved is not None
                todo.append((node,True))
                todo.extend((child,False) for child in reversed(node.saved))
        assert cursor==end
        return tuple(out)
    first,last=program(old,0,prefix),program(new,0,count)
    work=asdict(f.work)|{'flags_consumed':used,'refinement_splits':splits}
    assert work['count_queries']==0 and work['low_height_entries']==0
    return tuple(cut),prefix,first,last,work


class Prover(crypto.Prover):
    def consistency(self,m,n):
        assert 0 <= m <= n <= len(self.records)
        if m==0 or m==n:
            return Proof()
        a,b=[self.root(m)],[self.root(n)]
        digests,bits=[],[]
        while a:
            x,y=a[-1],b[-1]
            assert x.start==y.start
            sx,sy=self.summary(x),self.summary(y)
            reuse=sx==sy
            if x.size==y.size:
                bits.append(int(reuse))
            if reuse:
                digests.append(sx.digest); a.pop(); b.pop()
            else:
                target=a if x.size>=y.size else b
                target.extend(reversed(target.pop().children()))
        digests.extend(self.summary(node).digest for node in reversed(b))
        return Proof(tuple(digests),pack(bits))


class Verifier(crypto.Verifier):
    def __init__(self,context,radix,levels,kind):
        super().__init__(context,radix,levels,kind)
        self.profile=Profile(radix,levels)

    def consistency(self,old,new,proof):
        self.checkpoint(old); self.checkpoint(new)
        assert old.size<=new.size
        if old.size==0 or old.size==new.size:
            assert not proof.digests and not proof.flags and (old.size==0 or old==new)
            return {}
        cut,prefix,a,b,work=plan(old.size,new.size,self.profile,self.kind,len(proof.digests),proof.flags)
        summaries=tuple(crypto.Summary(end-start,digest) for (start,end),digest in zip(cut,proof.digests))
        assert self.wrap(self.close(summaries[:prefix],a))==old
        assert self.wrap(self.close(summaries,b))==new
        return work
