"""Digest-only diagnostics under the frozen prefix-size hash equations."""
from pathlib import Path
import model

crypto = model.imported('syntactic_prefix_crypto',Path(__file__).resolve().parent.parent/'prefix_sizes/model.py')


class Prover(crypto.Prover):
    def inclusion(self,n,index):
        steps,_ = model.path(n,index,self.profile,self.kind)
        return tuple(self.summary(model.expanded(node,self.profile)).digest for _,siblings in steps for node in siblings)

    def consistency(self,m,n):
        assert 0 <= m <= n <= len(self.records)
        if m==0 or m==n:
            return ()
        cut,_,_,_,_ = model.plan(m,n,self.profile,self.kind)
        return tuple(self.summary(model.expanded(node,self.profile)).digest for node in cut)


class Verifier(crypto.Verifier):
    def __init__(self,context,radix,levels,kind):
        super().__init__(context,radix,levels,kind)
        self.profile = model.Profile(radix,levels)

    def inclusion(self,cp,index,record,digests):
        self.checkpoint(cp)
        assert 0 <= index < cp.size
        steps,work = model.path(cp.size,index,self.profile,self.kind)
        assert len(digests)==sum(len(siblings) for _,siblings in steps)
        current,at = crypto.leaf(self.context,record),0
        for slot,siblings in steps:
            children = [crypto.Summary(x.size,digests[at+i]) for i,x in enumerate(siblings)]
            at += len(siblings)
            children.insert(slot,current)
            current = crypto.join(children)
        assert self.wrap(current)==cp
        return work

    def consistency(self,old,new,digests):
        self.checkpoint(old)
        self.checkpoint(new)
        assert old.size <= new.size
        if old.size==0 or old.size==new.size:
            assert not digests and (old.size==0 or old==new)
            return {}
        nodes,prefix,a,b,work = model.plan(old.size,new.size,self.profile,self.kind)
        assert len(nodes)==len(digests)
        cut = tuple(crypto.Summary(x.size,d) for x,d in zip(nodes,digests))
        assert self.wrap(self.close(cut[:prefix],a))==old
        assert self.wrap(self.close(cut,b))==new
        return work
