"""Publish historical-validity roots using only the current state and this batch of source emissions."""

from age_biased_catalogue import AgeCatalogue
from packed_digit_runs import require
from validity_history import Event,Gap
from validity_step import make_sparse,verify
from word_trie_locator import WordTrie


def forward_subtrees(root):
    pending=[(0,root)]
    def take(a,b):
        while pending:
            start,node=pending.pop()
            stop=start+node.count
            if stop<=a:
                continue
            if (start,stop)==(a,b):
                return node.value
            require(start<=a and b<=stop and node.left is not None,'unknown old native subtree')
            pending.append((start+node.left.count,node.right))
            pending.append((start,node.left))
        raise ValueError('missing original native subtree')
    return take


class LiveValidity:
    def __init__(self):
        initial=Gap(None,None,0,0)
        self.objects=[initial]
        self.tree=AgeCatalogue([initial.digest()])
        self.routes=WordTrie()
        self.events={}
        self.gaps={None:0}

    def lookup(self,key):
        if key in self.events:return self.events[key]
        place=self.routes.locate(key)
        return self.gaps[None if place.pred is None else place.pred.key]

    def publish(self,end,rows):
        before=self.tree.head
        keys=sorted({k for k,p,v in rows})
        require(end>before.size and all(before.size<=p<end for k,p,v in rows),'invalid publication extent')
        order=sorted(range(len(rows)),key=lambda i:(rows[i][1],i))
        original=[self.lookup(k) for k in keys]
        old_count=len(self.events)
        wire,root,count,stats,patches,added=make_sparse(
            self.objects,old_count,before.size,rows,order,original,before.digest,forward_subtrees(self.tree.root))
        verified=verify(before.count,old_count,before.digest,before.size,rows,order,wire)
        require(verified==(root,count),'root-only witness mismatch')
        for j,v in patches.items():
            self.objects[j]=v
        for v in added:
            i=len(self.objects)
            self.objects.append(v)
            if v.until:continue
            if isinstance(v,Event):
                if v.key not in self.events:
                    self.routes.insert(v.key,None,self.routes.locate(v.key))
                self.events[v.key]=i
            else:self.gaps[v.low]=i
        head=self.tree.publish(end,(v.digest() for v in added),rewrite=((i,v.digest()) for i,v in patches.items()))
        require(head.digest==root and len(self.events)==count,'mutable chronology differs from the verified update')
        return wire,stats
