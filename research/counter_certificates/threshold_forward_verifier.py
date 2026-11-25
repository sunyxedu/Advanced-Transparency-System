"""Root-only forward MMB updates with one additional client-owned stack for infrequent carries."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from external_prefix_caps import decode,encode
from mmb_client_terms import peaks,refine
from mmb_clock_tickets import lowbit
from packed_digit_runs import require


IV=bytes(32)
NIL=sha256(b'ATS-FFcached-empty-v1').digest()


def H(a,b):
    return sha256(a+b).digest()


def fold(start,words):
    for w in words:start=H(start,w)
    return start


def stack(t,base,progress,tail):
    return sha256(b'ATS-FFcached-cell-v1'+pack('>Q',t)+base+progress+tail).digest()


def suffix_widths(n,top):
    """Old and new cut share these received pure mountains, in chronological order."""
    start=n+1-top
    out=[]
    w=top//2
    while w>=2:
        out.append((0,start,w));start+=w;w//=2
    require(start==n-1,'incorrect low suffix boundary')
    return out


def native_prefix(src,stamp,end):
    def fetch(v):
        if not hasattr(src,'literals') or v in src.literals:
            return src.word(v)
        _,a,w=v
        require(w>=2 and a+w<=end,'requested an unreceived cold source row')
        return H(fetch((0,a,w//2)),fetch((0,a+w//2,w//2)))
    h=IV
    last=0
    for v in peaks(stamp-1):
        if v[1]+v[2]>end:break
        h=H(h,fetch(v));last=v[1]+v[2]
    require(last==end,'not a true prefix of the historical peak sequence')
    return h


def active_at(n,B):
    result=[]
    x=n+1
    s=B
    while s<=2*x:
        t=((x//s)+1)*s
        if t!=s and lowbit(t)==s and t-s//2<=x:
            u=s
            while u//2>=B and t-u//4<=x:u//=2
            result.append((t,s,u))
        s*=2
    return sorted(result,key=lambda z:-z[0])


def summary_spans(t,u):
    return tuple(v for v in peaks(t-1) if v[1]+v[2]<=t-u)


def attach_cut(n,B):
    active=active_at(n,B)
    if not active:return active,[],[],0
    current=tuple(peaks(n))
    wanted=[current]+[summary_spans(t,v) for t,s,u in active for v in (s,u)]
    cut=0
    while all(cut<len(row) and row[cut]==current[cut] for row in wanted):cut+=1
    start=sum(x[2] for x in current[:cut])
    all_spans={v for row in wanted for v in row[cut:]}
    return active,current,refine(start,n,all_spans),cut


@dataclass(frozen=True,slots=True)
class State:
    n:int
    pin:bytes
    helper:bytes
    B:int


def bootstrap(src,n,B):
    require(B>=2 and B.bit_count()==1,'need a dyadic small-carry cutoff')
    active,cur,front,j=attach_cut(n,B)
    common=fold(IV,[src.word(v) for v in cur[:j]]) if j else IV
    wire=(common if j and j<len(cur) else b'')+b''.join(src.word(v) for v in front)
    return wire


def open_boot(n,pin,B,wire):
    require(type(n) is int and 0<=n<1<<63 and B>=2 and B.bit_count()==1 and
            type(pin) is bytes and len(pin)==32 and (n or pin==IV),'invalid original checkpoint')
    active,cur,front,j=attach_cut(n,B)
    if not active:
        require(not wire,'unneeded old projections')
        return State(n,pin,NIL,B)
    lead=int(0<j<len(cur))
    require(type(wire) is bytes and len(wire)==32*(len(front)+lead),'old-root bootstrap word count')
    common=(wire[:32] if lead else pin) if j else IV
    words={v:wire[32*(i+lead):32*(i+lead+1)] for i,v in enumerate(front)}
    def get(v):
        if v not in words:
            _,a,w=v
            require(w>=2,'missing old authenticated leaf')
            words[v]=H(get((0,a,w//2)),get((0,a+w//2,w//2)))
        return words[v]
    require(fold(common,[get(v) for v in cur[j:]])==pin,'wrong old forward-bagged root')
    sid=NIL
    for t,s,u in active:
        base,progress=(fold(common,[get(v) for v in summary_spans(t,w)[j:]]) for w in (s,u))
        sid=stack(t,base,progress,sid)
    return State(n,pin,sid,B)


class Tape:
    def __init__(self,known,packet=None):
        self.prior=list(dict.fromkeys(known));self.index={v:i for i,v in enumerate(self.prior)}
        self.sent=[];self.refs=[];self.cursor=0
        self.incoming=None
        if packet is not None:
            if not packet:self.incoming=[]
            elif packet[0]==0:
                require(len(packet)%32==1,'wrong literal proof width')
                self.incoming=[packet[i:i+32] for i in range(1,len(packet),32)]
            else:
                tag,self.incoming=decode(packet)
                require(tag==b'FFref1' and type(self.incoming) is list,'wrong reference tape')
        self.distinct=0

    def available(self,w):
        if w not in self.index:
            self.index[w]=len(self.prior);self.prior.append(w)
        return w

    def get(self,producer):
        if self.incoming is None:
            w=producer()
            self.sent.append(w)
            self.refs.append(self.index.get(w,w))
            self.distinct+=int(w not in self.index)
        else:
            require(self.cursor<len(self.incoming),'missing native consistency operand')
            offered=self.incoming[self.cursor];self.cursor+=1
            if type(offered) is int:
                require(0<=offered<len(self.prior),'unverified original operand')
                w=self.prior[offered]
            else:w=offered
        require(type(w) is bytes and len(w)==32,'wrong native word')
        return self.available(w)

    def wire(self):
        if self.incoming is not None:
            require(self.cursor==len(self.incoming),'unused old proof words');return None
        if not self.sent:return b''
        return min((b'\0'+b''.join(self.sent),encode([b'FFref1',self.refs])),key=len)


class Server:
    def __init__(self,src,B,n=0):
        self.src,self.B,self.rows=src,B,[]
        for t,s,u in active_at(n,B):
            require(t-u<=n,'cannot initialize a future raw prefix before it arrives')
            self.push(t,native_prefix(src,t,t-s),native_prefix(src,t,t-u))
        self.state=State(n,src.root(n),self.rows[-1][3] if self.rows else NIL,B)

    def push(self,t,base,progress):
        prev=self.rows[-1][3] if self.rows else NIL
        self.rows.append((t,base,progress,stack(t,base,progress,prev)))

    def append(self,atom):
        nxt,wire,price,_=transition(self.state,atom,self.src.root(self.state.n+1),server=self)
        self.state=nxt
        return wire,price


def transition(old,atom,claimed,*,server=None,wire=None,derive=False):
    """Verify one actual append. Only honor a cached future prefix after its typed old stack opens."""
    require(type(atom) is bytes and len(atom)==32 and
            ((derive and claimed is None) or (type(claimed) is bytes and len(claimed)==32)), 'wrong input length')
    producing=server is not None
    src=server.src if producing else None
    t=old.n+2;r=lowbit(t);B=old.B
    high=r>=B and t!=r
    T=t+r;u=2*r;target=lowbit(T)
    start=T!=target and target==u and target>=B
    extend=T!=target and target>u and u>=B
    pop_targets=([t] if high else [])+([T] if extend else [])
    tape=Tape([IV,NIL,old.pin,old.helper,atom],wire)
    records=[]
    if pop_targets:
        for when in pop_targets:
            row=server.rows.pop() if producing else None
            require(not producing or row[0]==when,'source slot is not the next pending target')
            base=tape.get(lambda:row[1])
            partial=tape.get(lambda:row[2])
            records.append((base,partial))
        tail=tape.get(lambda:(server.rows[-1][3] if server.rows else NIL))
        test=tail
        for when,(base,partial) in reversed(list(zip(pop_targets,records,strict=True))):
            test=stack(when,base,partial,test)
        require(test==old.helper,'invalid locally authenticated future prefix')
    else:
        tail=old.helper

    # Form the actual next ordinary F-MMB root.
    before=merged=base=None
    if t==r:
        actual=H(old.pin,atom)
    elif high:
        base,partial=records[0]
        parts=suffix_widths(t-1,B)
        if parts:
            prev=tape.get(lambda:src.word((1,t-B//2,B//2)))
            words=[tape.get(lambda v=v:src.word(v)) for v in parts]
            require(fold(prev,words)==old.pin,'low original suffix was not under the old root')
        else:words=[]
        actual=H(fold(partial,words),atom)
    else:
        a=t-3*r
        before=tape.get(lambda:src.word((1,t-r,2*r))) if a else IV
        left=tape.get(lambda:src.word((0,a,r)))
        right=atom if r==1 else tape.get(lambda:src.word((0,a+r,r)))
        parts=[] if r==1 else suffix_widths(t-1,r)
        words=[tape.get(lambda v=v:src.word(v)) for v in parts]
        check=H(before,left)
        if r>=2:check=H(check,right)
        require(fold(check,words)==old.pin,'wrong ordinary old peak frontier')
        merged=H(left,right)
        base=H(before,merged)
        actual=H(fold(base,words),atom) if r>=2 else base
        tape.available(base);tape.available(merged)
    require(derive and claimed is None or actual==claimed,'the proposed F-MMB head is inconsistent')
    tape.available(actual)

    if start or extend:
        # At this real step the rightmost merge creates precisely the peak used by T.
        if before is None:
            if start:
                prev=IV if t==5*r else tape.get(lambda:src.word((1,t-r,4*r)))
                left=tape.get(lambda:src.word((0,t-5*r,2*r)))
                before=H(prev,left)
            else:
                before=IV if t==3*r else tape.get(lambda:src.word((1,t-r,2*r)))
            merged=tape.get(lambda:src.word((0,t-3*r,2*r)))
            require(H(before,merged)==base,'unlicensed old peak in prospective prefix')
        elif start:
            prev=IV if t==5*r else tape.get(lambda:src.word((1,t-r,4*r)))
            left=tape.get(lambda:src.word((0,t-5*r,2*r)))
            require(H(prev,left)==before,'unlicensed left peak for prospective merge')
        if start:
            result=H(prev,H(left,merged))
            nb,np=result,result
        else:
            nb,np=records[-1]
            np=H(np,merged)
        tail=stack(T,nb,np,tail)
        if producing:server.push(T,nb,np)
    if producing:
        require(tail==(server.rows[-1][3] if server.rows else NIL),'incorrect publisher private checkpoint')
    nxt=State(t-1,actual,tail,B)
    output=tape.wire()
    return nxt,output,(len(tape.sent),tape.distinct),tape.prior
