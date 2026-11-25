"""Deterministic mass slices, short scheduled receipts and rank-packed historical proof generation."""

from bisect import bisect_left, bisect_right
from collections import defaultdict

from epoch_owner_groups import EMPTY, Map, join, per_epoch, read_lookup
from epoch_owner_timing import Auditor, appointment, closure, fallback_slot, hashed, hold, slots, verify_ticket, word
from packed_digit_runs import require


LOW=b''
HIGH=b'\xff'*33
PAD=hashed(b'FtNoSlot',0)


def fence_hash(f):
    if f is None:
        return PAD
    lo,hi,root=f
    require((lo==LOW or word(lo)) and (hi==HIGH or word(hi)) and lo<hi and word(root),'bad original routing fence')
    return hashed(b'FtFence1',lo,hi,root)


def outerhash(lo,hi,root,l,r):
    return hashed(b'FtMicro1',lo,hi,root,l,r)


class Column:
    def __init__(self,flags):
        self.words,self.total=[],[0]
        for a in range(0,len(flags),64):
            bits=sum(int(v)<<i for i,v in enumerate(flags[a:a+64]))
            self.words.append(bits)
            self.total.append(self.total[-1]+bits.bit_count())

    def rank(self,i):
        a,b=divmod(i,64)
        v=self.words[a]
        return (v>>b)&1,self.total[a]+(v & ((1<<b)-1)).bit_count()


def sorted_union(left,right):
    i=j=0
    out=[]
    while i<len(left) and j<len(right):
        if left[i]<right[j]:
            out.append(left[i])
            i+=1
        elif left[i]>right[j]:
            out.append(right[j])
            j+=1
        else:
            out.append(left[i])
            i+=1
            j+=1
    out.extend(left[i:])
    out.extend(right[j:])
    return out


class Slices:
    def __init__(self,rows,offset,lo,hi,b):
        self.nodes={}
        blocks=[]
        for i in range(0,len(rows),b):
            chosen=rows[i:i+b]
            base=lo if i==0 else chosen[0][0]
            stop=rows[i+b][0] if i+b<len(rows) else hi
            hv=Map([(q,g,1) for q,g,w in chosen]).root
            blocks.append((base,stop,hv,offset+i,len(chosen),sum(w for q,g,w in chosen)))
        self.blocks=len(blocks)
        total=sum(x[-1] for x in blocks)
        prefix=[0]
        for x in blocks:
            prefix.append(prefix[-1]+self.blocks*x[-1]+total)
        def make(a,end):
            if a==end:
                return EMPTY
            mid=bisect_left(prefix,(prefix[a]+prefix[end]+1)//2,a+1,end+1)-1
            low,high,h,start,count,_=blocks[mid]
            l,r=make(a,mid),make(mid+1,end)
            out=outerhash(low,high,h,l,r)
            self.nodes[out]=(low,high,h,l,r,start,count)
            return out
        self.root=make(0,self.blocks)

    def search(self,q,at):
        steps=[]
        node=self.root
        while node!=EMPTY:
            lo,hi,h,l,r,start,count=self.nodes[node]
            if lo<=q<hi:
                local=Map([(key,g,1) for key,g in (at(i) for i in range(start,start+count))])
                require(local.root==h,'historic compact reconstruction failed')
                group,proof=local.lookup(q)
                return group,(steps,(lo,hi,h,l,r,proof))
            left=q<lo
            steps.append((lo,hi,h,r if left else l))
            node=l if left else r
        return None,(steps,None)


def read_slices(root,q,packet,*,max_steps=None):
    steps,pivot=packet
    require(word(q) and (max_steps is None or len(steps)<=max_steps),'excessive owner outer route')
    low,high=LOW,HIGH
    for lo,hi,h,side in steps:
        require(low<=lo<hi<=high and word(h) and word(side) and not lo<=q<hi,'invalid outer range step')
        if q<lo:
            high=lo
        else:
            low=hi
    if pivot is None:
        result=None
        hv=EMPTY
    else:
        lo,hi,h,l,r,proof=pivot
        require(low<=lo<=q<hi<=high and word(l) and word(r),'different original microblock')
        require(max_steps is None or len(steps)+len(proof[0])<=max_steps,'excessive owner comparison budget')
        result=read_lookup(h,q,proof)
        hv=outerhash(lo,hi,h,l,r)
    for lo,hi,h,side in reversed(steps):
        hv=outerhash(lo,hi,h,hv,side) if q<lo else outerhash(lo,hi,h,side,hv)
    require(hv==root,'wrong authentic slot contents')
    return result


class FenceAudit:
    """Validate the full coverage and unique numbering of an original's incremental slot stream."""
    def __init__(self,scope,descriptor):
        self.core=Auditor(scope)
        self.descriptor=descriptor
        self.last={}

    def __getattr__(self,name):
        return getattr(self.core,name)

    def accept(self,t,size,raw,rows):
        state=dict(self.last)
        for c,h in rows:
            kind,e,s,i=c
            if kind=='announce':
                require(h==hashed(b'FtMode01',self.scope,e,s),'changed appointed fence protocol')
                state[e,s]=LOW
            elif kind in ('atom','cell'):
                f=self.descriptor(e,s,i)
                require(fence_hash(f)==h,'unbound published range or local map')
                cursor=LOW if s==1 else state[e,s]
                if f is None:
                    require(cursor==HIGH,'premature padding omits possible owner keys')
                else:
                    require(f[0]==cursor,'gap, overlap, or reversed staged fence')
                    cursor=f[1]
                require(i+1!=slots(s) or cursor==HIGH,'incomplete final ID partition')
                if s>1:
                    state[e,s]=cursor
            elif kind=='close':
                require(state.pop((e,s),None)==HIGH,'unverified staged partition')
        result=self.core.accept(t,size,raw,rows)
        self.last=state
        return result


def slot_licensed(latest,old,end,span,index,key,f,opening):
    require(closure(end,span)<=latest.epoch and old.scope==latest.scope and
            old.epoch==appointment(end,span,index),'provisional, forked namespace or mistimed owner ticket')
    kind='atom' if span==1 else 'cell'
    hv=verify_ticket(old,(kind,end,span,index),opening)
    require(f is not None and f[0]<=key<f[1] and fence_hash(f)==hv,'false or unauthenticated hint')
    return f[2]


def fallback_fence(latest,end,span,index,key,f,proof):
    hv=fallback_slot(latest,end,span,key,proof,index=index)
    require(f is not None and f[0]<=key<f[1] and fence_hash(f)==hv,'wrong fallback fence')
    return f[2]


class Appointments:
    """An owner's current appointments only. Accepted tips come from its original gossip policy."""
    def __init__(self,scope,key):
        self.scope,self.key=scope,key
        self.pending={}

    def reserve(self,now,end,span,index,expected_ref,original_epoch_ids):
        require(now==end and (end,span) not in self.pending and 0<=index<slots(span) and original_epoch_ids>0,
                'missing, invalid or repeated registration-time hint')
        # The index is deliberately untrusted until opened. It determines just
        # one date, so withholding or a redirect is detectable without scanning.
        due=appointment(end,span,index)
        self.pending[end,span]=(due,index,tuple(expected_ref),original_epoch_ids,False)
        return due

    def receive(self,pin,accepted,end,span,f,opening,local):
        due,index,expected,rows,seen=self.pending[end,span]
        require(not seen and pin.epoch==due,'missed or duplicated appointed release')
        hold(pin,self.scope,accepted)
        kind='atom' if span==1 else 'cell'
        require(verify_ticket(pin,(kind,end,span,index),opening)==fence_hash(f) and f is not None and
                f[0]<=self.key<f[1],'appointment withheld or routed to another ID')
        budget=(32*(span.bit_length()**4)*rows).bit_length()+2
        require(read_slices(f[2],self.key,local,max_steps=budget)==expected,'incorrect provisional owner history')
        self.pending[end,span]=(due,index,expected,rows,True)

    def resolve(self,latest,accepted,end,span):
        hold(latest,self.scope,accepted)
        require(latest.epoch>=closure(end,span),'owner used an unfinished provisional table')
        _,_,expected,_,seen=self.pending[end,span]
        require(seen,'missing original appointment; an ordinary current-root proof is required')
        del self.pending[end,span]
        return expected


class Compact:
    """Serve old proofs from compact local routing, shared occurrence nodes and upper block hashes."""
    def __init__(self,epochs):
        self.rows,self.fences,self.lows,self.maps,self.routes={}, {}, {}, {}, {}
        self.incarnations,self.dates={},defaultdict(list)
        active={}
        self.publisher_ids=0
        for e,original in enumerate(epochs,1):
            ids=sorted(original)
            self.rows[e]=ids
            scale=1<<(max(1,len(ids))-1).bit_length()
            weights={q:1 for q in ids}
            groups={q:(e,e,per_epoch(original[q])) for q in ids}
            for q in ids:
                self.incarnations[q,e,e]=groups[q][2]
                self.dates[q].append(e)
            s=1
            while True:
                self.pack(e,s,ids,groups,weights,scale)
                if (e//s)%2:
                    break
                old_ids,old_groups,old_weights,old_scale=active.pop((e-s,s))
                merged=sorted_union(old_ids,ids)
                self.routes[e,2*s]=Column([q in old_groups for q in merged]),Column([q in groups for q in merged])
                new_scale=max(scale,old_scale)
                next_groups,next_weights={},{}
                for q in merged:
                    l,r=old_groups.get(q),groups.get(q)
                    if l and r:
                        group=join(l[2],r[2])
                        next_groups[q]=(l[0],r[1],group)
                        self.incarnations[q,l[0],r[1]]=group
                    else:
                        next_groups[q]=l or r
                    next_weights[q]=min(new_scale,old_weights.get(q,0)*(new_scale//old_scale)+
                                        weights.get(q,0)*(new_scale//scale))
                ids,groups,weights,scale=merged,next_groups,next_weights,new_scale
                s*=2
            active[e,s]=(ids,groups,weights,scale)
        self.live_ids=sum(len(x[0]) for x in active.values())

    def pack(self,e,s,ids,groups,weights,scale):
        k=slots(s)
        limit=(s//k)*scale
        cuts=[0]
        mass=0
        for i,q in enumerate(ids):
            if mass>=limit:
                cuts.append(i)
                mass=0
            mass+=weights[q]
        cuts.append(len(ids))
        tables=[]
        for a,b in zip(cuts,cuts[1:]):
            lo=LOW if a==0 else ids[a]
            hi=HIGH if b==len(ids) else ids[b]
            records=[(q,groups[q][2],weights[q]) for q in ids[a:b]]
            node=Slices(records,a,lo,hi,s.bit_length()**2)
            self.maps[e,s,len(tables)]=node
            tables.append((lo,hi,node.root))
        require(len(tables)<=k,'weighted partition exceeds public clock budget')
        self.lows[e,s]=[f[0] for f in tables]
        self.fences[e,s]=[*tables,*([None]*(k-len(tables)))]
        self.publisher_ids+=len(ids)

    def hint(self,e,s,q):
        return bisect_right(self.lows[e,s],q)-1

    def at_rank(self,e,s,rank):
        while s>1:
            l,r=self.routes[e,s]
            left,j=l.rank(rank)
            if left:
                rank=j
                e-=s//2
            else:
                yes,rank=r.rank(rank)
                require(yes,'unassigned merged row')
            s//=2
        return self.rows[e][rank]

    def group(self,e,s,q):
        known=self.dates.get(q,())
        a=bisect_right(known,e-s)
        b=bisect_right(known,e)
        return None if a==b else self.incarnations[q,known[a],known[b-1]]

    def lookup(self,e,s,q):
        i=self.hint(e,s,q)
        def fetch(rank):
            key=self.at_rank(e,s,rank)
            return key,self.group(e,s,key)
        group,proof=self.maps[e,s,i].search(q,fetch)
        return i,self.fences[e,s][i],group,proof
