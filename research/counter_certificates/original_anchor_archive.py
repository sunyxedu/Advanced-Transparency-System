"""Serialize the historical run DAG over the common original input and reopen it without publisher objects."""

from io import BytesIO
import external_prefix_caps as caps
from named_prefix_patricia import Packed,verify
from original_anchor_service import Raw,Run,Service,fork_ref,hash_bytes,leaf_ref
from packed_digit_runs import require


def freeze(service):
    directory=BytesIO()
    service.directory.packed(directory)
    # Index anchors on first use so leaf records need only a table handle.
    anchors=[];anchor_ids={};index={};records=[];heads=set()
    for seq in service.keys.values():
        for root in seq.roots:
            todo=[(root,False)]
            while todo:
                v,done=todo.pop()
                if v.ref in index:continue
                if v.children and not done:
                    todo.append((v,True));todo.extend((ch,False) for ch in reversed(v.children));continue
                if v.children:
                    data=[index[ch.ref] for ch in v.children]
                else:
                    ptr=0
                    if v.anchor is not None:
                        if v.anchor not in anchor_ids:
                            anchors.append(v.anchor);anchor_ids[v.anchor]=len(anchors)
                        ptr=anchor_ids[v.anchor]
                    data=[v.ref.low,v.ref.high,ptr]
                index[v.ref]=len(records);records.append([*data,v.ref.digest])
            heads.add(index[root.ref])
    extra=[(i,n,service.raw.values[i,n]) for i,n in sorted(service.raw.values.keys()-service.raw.native)]
    base=[b'OAdisk01',service.sizes,directory.getvalue(),anchors,records,sorted(heads)]
    return caps.encode([*base,extra]),len(caps.encode([*base,[]]))


class Reopened(Service):
    def __init__(self,blob,rows,leaves,raw_roots):
        tag,sizes,directory,anchors,records,heads,extra=caps.decode(blob)
        require(tag==b'OAdisk01' and sizes and sizes[0]==0 and all(a<b for a,b in zip(sizes,sizes[1:])) and
                len(sizes)==len(raw_roots),'wrong historical calendar')
        self.sizes=sizes;self.raw_roots=raw_roots
        self.directory=Packed(BytesIO(directory));self.raw=Raw(rows,leaves)
        require(self.directory.epochs==len(sizes),'wrong key history count')
        for n,root in zip(sizes,raw_roots,strict=True):
            require(self.raw.publish(n)==root,'different common original source')
        for i,n,h in extra:
            require(0<=i<i+n<=sizes[-1] and self.raw.digest(i,n)==h,'wrong stored original fragment')
        require(len(set(map(tuple,anchors)))==len(anchors),'duplicate original operand')
        nodes=[]
        for data in records:
            if len(data)==4:
                a,b,ptr,h=data
                require(type(ptr) is int and 0<=ptr<=len(anchors),'invalid raw operand pointer')
                span=tuple(anchors[ptr-1]) if ptr else None
                require(not span or 0<=span[0]<span[0]+span[1]<=sizes[-1],'unavailable original interval')
                rr=leaf_ref(a,b,span,self.raw.digest(*span) if span else None)
                v=Run(rr,span)
            else:
                require(len(data)==3,'unknown history record')
                i,j,h=data
                require(all(type(k) is int and 0<=k<len(nodes) for k in (i,j)),'unknown historical child')
                l,r=nodes[i],nodes[j];rr=fork_ref(l.ref,r.ref);v=Run(rr,children=(l,r))
            require(rr.digest==h,'incorrect stored run hash')
            nodes.append(v)
        require(all(type(i) is int and 0<=i<len(nodes) for i in heads),'bad head reference')
        self.roots={hash_bytes(b'OAhead01',nodes[i].ref.wire()):nodes[i] for i in heads}

    def lookup(self,e,name,path):
        h=verify(self.directory.layout,self.directory.root(e),name,path)
        if h is None:return None
        v=self.roots.get(h.posting)
        require(v and v.ref.high==h.last,'key has no materialized posting head')
        return v
