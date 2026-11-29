"""Check reconstruction of hidden native labels from coded advice and first operand/output appointments."""

from collections import Counter, deque
from hashlib import sha256
from math import comb
from random import Random

from packed_digit_runs import require
from rank_page_cover import split_size


def xor(a,b):
    return bytes(x^y for x,y in zip(a,b,strict=True))


class Graph:
    def __init__(self,n,seed):
        self.n=n
        rng=Random(seed)
        self.id={}
        self.spans=[]
        self.children=[]
        self.labels=[]
        self.body=[b"original fixed input "+p.to_bytes(4,"big") for p in range(n)]
        def make(a,w):
            if (a,w) in self.id:return self.id[a,w]
            kids=()
            if w>1:
                k=split_size(w)
                kids=make(a,k),make(a+k,w-k)
            v=self.id[a,w]=len(self.spans)
            self.spans.append((a,w))
            self.children.append(kids)
            self.labels.append(rng.randbytes(16))
            return v
        self.prefix=[make(0,k) for k in range(1,n+1)]
        self.free=set(self.prefix)|{self.id[i,1] for i in range(n)}
        require(len(set(self.labels))==len(self.labels),"label collision in fixed test table")
        self.inputs={self.message(i,self.labels):i for i in range(len(self.labels))}
        require(len(self.inputs)==len(self.labels),"native input collision in fixed test table")

    def message(self,i,words):
        if not self.children[i]:
            return b"\0"+self.body[self.spans[i][0]]
        a,b=self.children[i]
        if words[a] is None or words[b] is None:
            return None
        return b"\1"+words[a]+words[b]

    def frontier(self,places,held=None):
        held=self.n if held is None else held
        require(1<=held<=self.n and all(0<=p<held for p in places),"point outside held RFC prefix")
        boundary=[]
        def walk(v,active):
            if not active:
                boundary.append(v)
            elif self.children[v]:
                l,r=self.children[v]
                split=self.spans[r][0]
                walk(l,[x for x in active if x<split])
                walk(r,[x for x in active if x>=split])
        walk(self.prefix[held-1],places)
        return boundary

    def background(self,message):
        return sha256(b"separate background\xff"+message).digest()[:16]


class Fixture:
    def __init__(self,graph,width,batch,*,twin=False):
        self.graph=graph
        peak=1 << (graph.n.bit_length()-1)
        starts=([2*width,3*width] if twin else list(range(width,peak,2*width)))
        self.targets=[graph.id[a,width] for a in starts]
        self.groups=[]
        advised=set()
        for i in range(0,len(starts),batch):
            targets=self.targets[i:i+batch]
            places=[(a ^ width)+(j%width) for j,a in enumerate(starts[i:i+batch])]
            cut=graph.frontier(places)
            require(set(targets)<=set(cut),"a required original block is absent from its compact proof")
            self.groups.append((targets,places,cut))
            advised.update(set(cut)-set(self.targets))
        self.probes=[]
        if twin:
            advised.update(self.targets)
            self.probes.append((self.targets[0],self.targets[1]))
        else:
            for j,(v,a) in enumerate(zip(self.targets,starts,strict=True)):
                if j%3==0:
                    advised.add(v)
                    l=graph.id[a-width,width]
                    advised.add(l)
                    self.probes.append((l,v))
                elif j%3==1:
                    advised.update(graph.children[v])
        free=sorted(graph.free)
        self.anchor={v:free[v%len(free)] for v in advised-graph.free}
        self.advice={v:xor(graph.labels[v],graph.labels[k]) for v,k in self.anchor.items()}

    def serve(self,public,oracle,output):
        g=self.graph
        wires=[]
        for group,(targets,places,cut) in enumerate(self.groups):
            memo={}
            def value(v):
                if v in public:return public[v]
                if v in self.advice:return xor(self.advice[v],public[self.anchor[v]])
                if v not in memo:
                    l,r=g.children[v]
                    memo[v]=oracle(b"\1"+value(l)+value(r))
                return memo[v]
            oracle(b"ordinary arbitrary length background probe "+bytes(100+group))
            if self.advice:
                opaque=value(next(iter(self.advice)))
                oracle(b"unprogrammed literal containing a real digest "+opaque+bytes(73))
            if group<len(self.probes):
                a,b=self.probes[group]
                oracle(b"\1"+value(a)+value(b))
            transcript=[value(v) for v in cut]
            returned=dict(zip(cut,transcript,strict=True))
            for v in targets:
                output(v,returned[v])
            wires.append(transcript)
        return wires


def check(n,width,batch,seed,*,twin=False):
    g=Graph(n,seed)
    f=Fixture(g,width,batch,twin=twin)
    public={i:g.labels[i] for i in g.free}
    events=[]
    actual_calls=[]
    def original(message):
        v=g.inputs.get(message)
        events.append(("query",len(actual_calls),v))
        actual_calls.append(message)
        return g.background(message) if v is None else g.labels[v]
    def original_output(v,x):
        require(x==g.labels[v],"source did not return a true committed target")
        events.append(("output",v,v))
    wire=f.serve(public,original,original_output)
    require(all(values==[g.labels[i] for i in cut] for values,(_,_,cut) in zip(wire,f.groups,strict=True)),
            "original frontier fields differ")
    for supplied,(_,places,cut) in zip(wire,f.groups,strict=True):
        fill=dict(zip(cut,supplied,strict=True))
        fill.update((g.id[p,1],public[g.id[p,1]]) for p in places)
        def verify(v):
            if v in fill:return fill[v]
            a,b=g.children[v]
            message=b"\1"+verify(a)+verify(b)
            return g.labels[g.inputs[message]] if message in g.inputs else g.background(message)
        require(verify(g.prefix[-1])==public[g.prefix[-1]],"compact source did not reach the original endpoint")
    queried=set(g.inputs[m] for m in actual_calls if m in g.inputs)
    hidden={}
    for root in f.targets:
        layer=deque([root])
        while layer:
            v=layer.popleft()
            if g.children[v] and v not in queried:
                hidden[v]=root
                break
            layer.extend(g.children[v])
    require(len(hidden)>=len(f.targets)-len(actual_calls)//(width-1) and not (set(hidden)&g.free),
            "full-block query accounting failed")
    appointments=first_appointments(g,hidden,events)
    reconstructed_wire,known,calls=replay_appointments(g,appointments,lambda oracle,output:f.serve(public,oracle,output))
    require(reconstructed_wire==wire and known==g.labels and calls==len(actual_calls),
            "the decoder failed to reconstruct every hidden independent value")
    slots=Counter((kind,event) for kind,event,_ in appointments.values())
    return dict(groups=len(f.groups),queries=calls,hidden=len(hidden),output_hints=sum(k=="output" for k,_,_ in appointments.values()),
                double_appointments=sum(count>1 for count in slots.values()))


def first_appointments(g,hidden,events):
    """Mark the first genuine child operand or designated proof output for each omitted label."""
    appointments={}
    for kind,event,v in events:
        if kind=="query" and v is not None:
            for side,c in enumerate(g.children[v]):
                if c in hidden and c not in appointments:
                    appointments[c]=(kind,event,side)
        elif kind=="output" and v in hidden and v not in appointments:
            appointments[v]=(kind,event,0)
    require(set(appointments)==set(hidden),"an omitted label has no true operand or designated output")
    return appointments


def replay_appointments(g,appointments,run):
    """Simulate the provider from the label complement and the supplied operand/output appointments."""
    known=[None if i in appointments else h for i,h in enumerate(g.labels)]
    at={}
    for v,(kind,event,side) in appointments.items():
        at.setdefault((kind,event),[]).append((v,side))
    calls=0
    matches={}
    def rebuild():
        matches.clear()
        for i in range(len(known)):
            m=g.message(i,known)
            if m is not None:
                matches[m]=i
    rebuild()
    def reconstructed(message):
        nonlocal calls
        slots=at.get(("query",calls),())
        calls+=1
        for v,side in slots:
            require(len(message)==33 and message[0]==1,"invalid operand appointment")
            known[v]=message[1+16*side:17+16*side]
        if slots:rebuild()
        v=matches.get(message)
        if v is None:return g.background(message)
        require(known[v] is not None,"a programmed response was queried before its omitted label was recovered")
        return known[v]
    def recovered_output(event,value):
        slots=at.get(("output",event),())
        if slots:
            for v,_ in slots:
                known[v]=value
            rebuild()
    return run(reconstructed,recovered_output),known,calls


def finite_bits(n,targets,budget,width,word_bits,*,loss_bits=1):
    """Conservative encoded bits at joint success after coupling at least 2^-loss_bits; all native raw leaf hashes free."""
    if not (all(type(x) is int for x in (n,targets,budget,width,word_bits,loss_bits)) and
            1<=targets<=n and budget>=0 and width>=2 and width&(width-1)==0 and word_bits>0 and loss_bits>=0):
        raise ValueError("invalid native block or advice parameters")
    peak=1 << (n.bit_length()-1)
    m=peak//(2*width)
    q=((m+targets-1)//targets)*budget
    g=max(0,m-q//(width-1))
    if not g:return 0
    ceil_log=lambda v:(v-1).bit_length()
    overhead=ceil_log(comb(m,g))+g*(ceil_log(width-1)+ceil_log(2*q+m))
    return max(0,g*word_bits-overhead-loss_bits)


if __name__=="__main__":
    results=[]
    for seed in range(11):
        for n in (64,91,128):
            for width in (4,8,16):
                for batch in (1,2,5):
                    results.append(check(n,width,batch,seed))
        results.append(check(64,8,1,seed,twin=True))
    require(any(r["double_appointments"] for r in results) and any(r["output_hints"] for r in results),
            "did not exercise simultaneous operand appointments and literal output reconstruction")
    print(len(results),"coded transcript reconstructions;",sum(r["hidden"] for r in results),"omitted native labels")
