"""Verify a dense original map query from a leaf stream and its much smaller complement."""

from collections import Counter

from native_sibling_syndromes import moments,project,xor
from packed_digit_runs import require
from vindex_history import digest


class _Known:
    """Fixed-size leaf batches avoid storing the full occupied level for dense interpolation."""
    def __init__(self,n,holes,sides,policy,j):
        self.n,self.holes,self.sides=n,holes,sides
        sketch=policy.sketches.get(j) if len(holes)>1 else None
        self.steps=None if sketch is None else sketch.schedule(holes,sides)
        self.graph=sketch if self.steps is not None else None
        self.sums=[0]*(self.graph.rows if self.graph is not None else len(holes))
        self.indices=[]
        self.words=[]

    def consume(self,i,value):
        if self.graph is not None:
            d=int.from_bytes(value,'little')
            for q in self.graph.neighbors[i]:
                self.sums[q]^=d
        elif len(self.holes)==1:
            self.sums[0]^=int.from_bytes(value,'little')
        else:
            self.indices.append(i)
            self.words.append(value)
            if len(self.words)==32:
                self.flush()

    def flush(self):
        if self.words:
            for i,d in enumerate(moments(self.indices,self.words,len(self.holes))):
                self.sums[i]^=int.from_bytes(d,'little')
            self.indices.clear()
            self.words.clear()

    def recover(self,packet):
        self.flush()
        sums=[v.to_bytes(32,'little') for v in self.sums]
        known=(self.graph.masked(self.steps,self.sides,sums) if self.graph is not None
               else project(self.n,self.holes,self.sides,sums))
        return [xor(a,b) for a,b in zip(known,packet,strict=True)]


def verify_complement(policy,root,missing,leaf_stream,packet,join,*,collect=False):
    """leaf_stream yields (original position, leaf digest) once in increasing selected position order."""
    require(digest(root) and type(packet) is bytes and len(missing)<policy.size
            and all(type(i) is int and 0<=i<policy.size for i in missing)
            and all(a<b for a,b in zip(missing,missing[1:])),'invalid complement or native root')
    holes=set(missing)
    affected=set(holes)
    mixed=[]
    edges=[]
    known=[]
    work=Counter()
    for j in range(policy.height):
        mixed.append(tuple(affected-holes))
        n=policy.size>>j
        frontier=tuple(sorted(i for i in holes if i^1 not in holes))
        edges.append(frontier)
        if frontier and policy.kinds[j]=='checks' and len(holes)<=policy.widths[j]:
            known.append(_Known(n,tuple(sorted(holes)),frontier,policy,j))
        else:
            known.append(None)
        holes={i>>1 for i in holes if not i&1 and i+1 in holes}
        affected={i>>1 for i in affected}
    mixed.append(tuple(affected-holes))
    require(len(packet)==32*sum(map(len,edges)),'incomplete ordinary side-word count')
    work['mixed_nodes']=sum(map(len,mixed))
    work['accumulator_words']=sum(len(acc.sums) for acc in known if acc is not None)
    def observe(h,i,v):
        if h<policy.height and known[h] is not None:
            known[h].consume(i,v)
    source=iter(leaf_stream)
    remaining=iter(missing)
    hole=next(remaining,None)
    stack=[]
    for pos in range(policy.size):
        if pos==hole:
            hole=next(remaining,None)
            continue
        row=next(source,None)
        require(row is not None and row[0]==pos and digest(row[1]),'selected native leaves out of order')
        i,v=pos,row[1]
        h=0
        observe(h,i,v)
        while i&1 and stack and stack[-1][:2]==(h,i-1):
            left=stack.pop()[2]
            i>>=1
            h+=1
            v=join(h,i,left,v)
            work['native_joins']+=1
            observe(h,i,v)
        stack.append((h,i,v))
        work['max_stream_stack']=max(work['max_stream_stack'],len(stack))
    require(next(source,None) is None,'extra original leaf after selected stream')
    ready={(h,i):d for h,i,d in stack}
    pos=0
    ordinary=[] if collect else None
    for h in range(policy.height+1):
        for i in mixed[h]:
            left=ready.pop((h-1,2*i))
            right=ready.pop((h-1,2*i+1))
            v=join(h,i,left,right)
            ready[h,i]=v
            work['native_joins']+=1
            observe(h,i,v)
        if h==policy.height:
            break
        end=pos+len(edges[h])*32
        values=[packet[j:j+32] for j in range(pos,end,32)]
        if known[h] is not None:
            values=known[h].recover(values)
            work['coded_siblings']+=len(values)
            work['peeled_siblings']+=len(values) if known[h].graph is not None else 0
        if collect:
            ordinary.extend(values)
        ready.update(((h,i),v) for i,v in zip(edges[h],values,strict=True))
        work['max_boundary_entries']=max(work['max_boundary_entries'],len(ready))
        pos=end
    require(ready=={(policy.height,0):root},'streamed native verification differs from the true old root')
    return work,b''.join(ordinary) if collect else None
