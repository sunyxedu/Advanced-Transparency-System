"""A client-held authenticated working state for original MMB increments and sparse catch-up."""

from collections import Counter
from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from struct import pack

from external_prefix_caps import decode,encode
from mmb_client_terms import bootstrap_need,boot_values,evaluate,jump_plan
from mmb_clock_tickets import pop_order,push_order
from packed_digit_runs import require


EMPTY=sha256(b'ATS-mmb-ticket-empty-v1').digest()
TAG=b'ATS-mmb-ticket-v1\0'


def flatten(value):
    return (value,) if isinstance(value,bytes) else value


def pack_value(v,value):
    if isinstance(value,bytes):
        require(len(value)==32,'invalid native word')
        return value
    require(v[0]==1 and len(value)==2 and all(len(w) in (0,32) for w in value),'invalid native double-bag value')
    a,b=value
    return bytes([int(bool(a))+2*int(bool(b))])+a+b


def unpack_value(profile,v,data):
    if v[0]==0 or not profile.double:
        require(type(data) is bytes and len(data)==32,'invalid literal register')
        return data
    require(type(data) is bytes and data and data[0]<4 and len(data)==1+32*data[0].bit_count(),
            'invalid double-bag register')
    i=1+(32 if data[0]&1 else 0)
    return data[1:i],data[i:]


def stack_hash(ticket,value,tail):
    _,d,(kind,a,w)=ticket
    require(type(tail) is bytes and len(tail)==32,'malformed old stack suffix')
    ident=pack('>BQQB',kind,a,d,w.bit_length()-1)
    return sha256(TAG+ident+pack_value(ticket[2],value)+tail).digest()


def codes(values,k):
    bits=(k-1).bit_length()
    x=0
    for i,v in enumerate(values):
        require(0<=v<k,'invalid public stack selector')
        x|=v<<(bits*i)
    return x.to_bytes((len(values)*bits+7)//8,'little')


def unpack_codes(data,n,k):
    bits=(k-1).bit_length()
    require(type(data) is bytes and len(data)==(n*bits+7)//8,'incorrect stack selector length')
    x=int.from_bytes(data,'little')
    seq=[(x>>(bits*i))&((1<<bits)-1) for i in range(n)]
    require(x>>(n*bits)==0 and all(v<k for v in seq),'noncanonical stack selector')
    return seq


def pair(a,b):
    return sha256(b'ATS-mmb-lane-vector-v1\0'+a+b).digest()


@cache
def null(height):
    return pair(null(height-1),null(height-1)) if height else EMPTY


def sparse_levels(known,lanes):
    rows=[dict(known)]
    for h in range((lanes-1).bit_length()):
        prior=rows[-1]
        parents={i//2 for i in prior}
        empty=null(h)
        rows.append({i:pair(prior.get(2*i,empty),prior.get(2*i+1,empty)) for i in parents})
    return rows


def vector(known,lanes):
    if isinstance(known,dict):
        return sparse_levels(known,lanes)[-1].get(0,null((lanes-1).bit_length()))
    h=(lanes-1).bit_length()
    work=list(known)+[EMPTY]*((1<<h)-lanes)
    while len(work)>1:work=[pair(a,b) for a,b in zip(work[::2],work[1::2],strict=True)]
    return work[0]


def vector_intervals(lanes,affected):
    if not affected:return []
    height=(lanes-1).bit_length()
    seen={*affected}
    result=[]
    for h in range(height):
        result.extend((i^1,h) for i in sorted(seen) if i^1 not in seen)
        seen={i//2 for i in seen}
    return result


def vector_side(roots,lanes,intervals):
    if isinstance(roots,dict):
        rows=sparse_levels(roots,lanes)
        return [rows[h].get(i,null(h)) for i,h in intervals]
    def at(i,h):
        if not h:return roots[i] if i<lanes else EMPTY
        return pair(at(2*i,h-1),at(2*i+1,h-1))
    return [at(i,h) for i,h in intervals]


def vector_fold(inputs,lanes,hidden,intervals):
    nodes=dict(zip(intervals,hidden,strict=True))
    nodes.update({(i,0):w for i,w in inputs.items()})
    def at(i,h):
        if (i,h) in nodes:return nodes[i,h]
        require(h>0,'missing private register lane')
        return pair(at(2*i,h-1),at(2*i+1,h-1))
    return at(0,(lanes-1).bit_length())


def pack_optional(words,defaults):
    flags=bytearray((len(words)+7)//8);out=[]
    for i,(w,b) in enumerate(zip(words,defaults,strict=True)):
        if w!=b:
            flags[i//8]|=1<<(i%8);out.append(w)
    return bytes(flags)+b''.join(out)


def unpack_optional(data,defaults):
    n=len(defaults);p=(n+7)//8
    require(type(data) is bytes and len(data)>=p and not (len(data)-p)%32
            and (not n%8 or not data[p-1]>>(n%8)),'invalid lane subproof')
    out=[]
    for i,d in enumerate(defaults):
        if data[i//8]>>(i%8)&1:
            w=data[p:p+32];p+=32
            require(len(w)==32 and w!=d,'nonminimal disclosed lane digest')
            out.append(w)
        else:out.append(d)
    require(p==len(data),'unused lane evidence')
    return out

def packet(labels,values,rear,cut,fresh):
    if not (labels or values or rear or cut):
        return b'\0'+fresh if fresh else b''
    return encode([b'MmbTick1',labels,values,rear,cut,fresh])


def fields(wire):
    if not wire or wire[0]==0:return b'',[],b'',b'',wire[1:]
    tag,labels,values,rear,cut,fresh=decode(wire)
    require(tag==b'MmbTick1','different transition grammar')
    return labels,values,rear,cut,fresh


@dataclass
class Client:
    size:int
    pin:bytes
    local_cutoff:int
    lanes:int
    sealed:bool
    trusted:object
    held:dict
    route:object=None


def ordered(tickets,push,cutoff):
    return sorted((v for v in tickets if v[2][2]>cutoff),key=push_order if push else pop_order)

class SparseVector:
    def __init__(self,lanes):
        self.height=(lanes-1).bit_length()
        self.nodes={}

    def set(self,index,word):
        h=0
        while True:
            key=(index,h)
            if word==null(h):self.nodes.pop(key,None)
            else:self.nodes[key]=word
            if h==self.height:break
            other=self.nodes.get((index^1,h),null(h))
            word=pair(other,word) if index&1 else pair(word,other)
            index//=2
            h+=1

    def side(self,positions):
        return [self.nodes.get((i,h),null(h)) for i,h in positions]

    def root(self):
        return self.nodes.get((0,self.height),null(self.height))


class SparseLanes:
    def __init__(self,lanes):
        self.lanes=lanes
        self.rows={}

    def __len__(self):
        return self.lanes

    def __getitem__(self,i):
        return self.rows.setdefault(i,[])

    def tops(self):
        return {i:s[-1][2] for i,s in self.rows.items() if s}


def head_at(values,i):
    return values.get(i,EMPTY) if isinstance(values,dict) else values[i]



class Server:
    def __init__(self,source,layout,*,sealed=False):
        self.source,self.layout,self.sealed=source,layout,sealed
        self.local_routing=getattr(layout,'local_routing',False)
        if self.local_routing:
            require(sealed,'sparse public polynomial routing uses a sealed vector')
            self.stacks=SparseLanes(layout.lanes)
            self.vindex=SparseVector(layout.lanes)
        else:self.stacks=[[] for _ in range(max(1,layout.lanes))]
        self.local=layout.local
        self.now=0

    def tops(self):
        if self.local_routing:return self.stacks.tops()
        return [s[-1][2] if s else EMPTY for s in self.stacks]

    def add(self,ticket,value):
        lane=self.layout.lane(ticket)
        s=self.stacks[lane]
        old=s[-1][2] if s else EMPTY
        s.append((ticket,value,stack_hash(ticket,value,old)))
        if self.local_routing:self.vindex.set(lane,s[-1][2])

    def attach(self,m):
        self.stacks=SparseLanes(self.layout.lanes) if self.local_routing else [[] for _ in self.stacks]
        if self.local_routing:self.vindex=SparseVector(self.layout.lanes)
        tickets,front=bootstrap_need(m)
        out=ordered(tickets,True,self.local)
        for t in out:self.add(t,self.source.word(t[2]))
        self.now=m
        raw=[self.source.word(v) for v in front]
        return encode([b'MmbInit1',b'' if self.local_routing else codes([self.layout.lane(t) for t in out],len(self.stacks)),b''.join(raw)])

    def advance(self,n,*,supplied=False):
        m=self.now
        old,new,_,front,_=jump_plan(m,n)
        pops=ordered(old,False,self.local);pushes=ordered(new,True,self.local)
        pop_lanes=[self.layout.lane(t) for t in pops];push_lanes=[self.layout.lane(t) for t in pushes]
        affected=sorted(set(pop_lanes+push_lanes))
        intervals=vector_intervals(len(self.stacks),affected) if self.sealed else []
        hidden=self.vindex.side(intervals) if self.local_routing else vector_side(self.tops(),len(self.stacks),intervals)
        old_values={}
        for t,c in zip(pops,pop_lanes,strict=True):
            saved,v,_=self.stacks[c].pop()
            require(saved==t,'calendar lane would cross a retained word')
            old_values[t[2]]=v
            if self.local_routing:
                row=self.stacks.rows[c]
                self.vindex.set(c,row[-1][2] if row else EMPTY)
                if not row:del self.stacks.rows[c]
        if self.local_routing:
            after_pop={i:self.vindex.nodes.get((i,0),EMPTY) for i in affected}
        else:after_pop=self.tops()
        # A retained-head client knows the previous stack suffix on a push-only lane.
        need=affected if self.sealed else sorted(set(pop_lanes))
        rear=pack_optional([head_at(after_pop,i) for i in need],[EMPTY]*len(need))
        cut=pack_optional(hidden,[null(h) for _,h in intervals])
        for t,c in zip(pushes,push_lanes,strict=True):self.add(t,self.source.word(t[2]))
        fresh=b'' if supplied else b''.join(self.source.word(v) for v in front)
        vals=[pack_value(v,old_values[v]) for v in sorted(old_values)]
        self.now=n
        return packet(b'' if self.local_routing else codes(pop_lanes+push_lanes,len(self.stacks)),vals,rear,cut,fresh)


def attach(profile,m,pin,wire,lanes,local,*,sealed=False,route=None):
    require(lanes>=1 and local>=0,'invalid registered working geometry')
    tag,selectors,literals=decode(wire)
    require(tag==b'MmbInit1' and type(literals) is bytes and len(literals)%32==0,'invalid bootstrap packet')
    tickets,front=bootstrap_need(m)
    values=boot_values(profile,m,pin,front,[literals[i:i+32] for i in range(0,len(literals),32)],tickets)
    out=ordered(tickets,True,local)
    if route is not None:
        require(sealed and route.lanes==lanes and route.local==local and not selectors,'unapproved private-state routing')
        tags=[route.lane(t) for t in out];heads={}
    else:
        tags=unpack_codes(selectors,len(out),lanes);heads=[EMPTY]*lanes
    for t,c in zip(out,tags,strict=True):heads[c]=stack_hash(t,values[t[2]],head_at(heads,c))
    retained={t:values[t[2]] for t in tickets if t[2][2]<=local}
    return Client(m,pin,local,lanes,sealed,vector(heads,lanes) if sealed else tuple(heads),retained,route)


def advance(profile,state,n,pin,wire,*,atoms=None,observed=None,in_place=False):
    """Old state is immutable on rejection. Colors guide availability; typed pop authentication binds the data."""
    m=state.size
    labels,raw_old,rear,cut,fresh=fields(wire)
    require(type(fresh) is bytes and len(fresh)%32==0,'invalid increment message')
    old,new,roots,front,planned=jump_plan(m,n)
    pops=ordered(old,False,state.local_cutoff);pushes=ordered(new,True,state.local_cutoff)
    if state.route is not None:
        require(not labels,'unexpected untrusted stack selector')
        tags=[state.route.lane(t) for t in (*pops,*pushes)]
    else:tags=unpack_codes(labels,len(pops)+len(pushes),state.lanes)
    pl,sl=tags[:len(pops)],tags[len(pops):]
    affected=sorted(set(tags));need=affected if state.sealed else sorted(set(pl))
    bottom=dict(zip(need,unpack_optional(rear,[EMPTY]*len(need)),strict=True))
    prior={i:bottom[i] if i in bottom else state.trusted[i] for i in affected}
    old_values={}
    for t in old:
        if t[2][2]<=state.local_cutoff:
            require(t in state.held,'missing verified local register')
            old_values[t[2]]=state.held[t]
    ids=sorted({t[2] for t in pops})
    require(type(raw_old) is list and len(raw_old)==len(ids),'wrong number of authenticated registers')
    old_values.update((v,unpack_value(profile,v,raw)) for v,raw in zip(ids,raw_old,strict=True))
    for t,c in reversed(list(zip(pops,pl,strict=True))):
        prior[c]=stack_hash(t,old_values[t[2]],prior[c])
    intervals=vector_intervals(state.lanes,affected) if state.sealed else []
    hidden=unpack_optional(cut,[null(h) for _,h in intervals])
    if state.sealed:
        if affected:
            require(vector_fold(prior,state.lanes,hidden,intervals)==state.trusted,'incorrect old private state')
    else:
        require(all(state.trusted[i]==v for i,v in prior.items()),'incorrect old private stack')

    if atoms is None:
        cells=[fresh[i:i+32] for i in range(0,len(fresh),32)]
    else:
        require(not fresh and len(atoms)==n-m and all(type(a) is bytes and len(a)==32 for a in atoms),
                'wrong fresh original leaf count')
        def seg(start,width):
            if width==1:return atoms[start-m]
            h=width//2
            return profile.join(seg(start,h),seg(start+h,h))
        cells=[seg(start,w) for _,start,w in front]
    values=evaluate(profile,m,n,pin,old_values,roots,front,cells,observed=observed)
    current={i:bottom[i] if i in bottom else state.trusted[i] for i in affected}
    for t,c in zip(pushes,sl,strict=True):current[c]=stack_hash(t,values[t[2]],current[c])
    if state.sealed:
        trusted=vector_fold(current,state.lanes,hidden,intervals) if affected else state.trusted
    else:
        trusted=tuple(current.get(i,x) for i,x in enumerate(state.trusted))
    low=state.held if in_place else state.held.copy()
    for t in old:
        if t[2][2]<=state.local_cutoff:del low[t]
    for t in new:
        if t[2][2]<=state.local_cutoff:low[t]=values[t[2]]
    next_state=Client(n,pin,state.local_cutoff,state.lanes,state.sealed,trusted,low,state.route)
    price=Counter(fresh_words=0 if atoms is not None else len(front),stack_values=len(ids),
                  stack_value_words=sum(len(x)//32 for x in raw_old),old_tail_words=(len(rear)-(len(need)+7)//8)//32,
                  vector_side_words=(len(cut)-(len(intervals)+7)//8)//32,popped=len(pops),pushed=len(pushes),
                  cone_nodes=planned,routing_bytes=len(labels),local_ticket_records=len(low))
    return next_state,price
