"""Authenticate exactly the disclosed source slices needed by a finite projected transducer."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_history import digest,uint


@dataclass(frozen=True)
class Machine:
    """A verifier-owned, total Mealy table; each cell is (next_state, output_bitmask)."""
    table: tuple
    initial: int
    keys: tuple
    classifier: str

    def __post_init__(self):
        require(self.table and uint(self.initial) and self.initial<len(self.table) and
                self.classifier in ('first','third-from-end','octets-mod-alphabet') and len(self.table[0])>0 and
                (self.classifier=='octets-mod-alphabet' or len(self.table[0])<=256) and
                len(set(self.keys))==len(self.keys) and all(type(k) is bytes for k in self.keys),'bad public machine')
        for row in self.table:
            require(len(row)==len(self.table[0]) and all(uint(s) and s<len(self.table) and type(v) is int and v>=0
                    and v<1<<len(self.keys) for s,v in row),'incomplete public transition table')

    @property
    def policy_id(self):
        return sha256(caps.encode([b'MealyW01',self.classifier,self.keys,self.initial,self.table])).digest()

    def symbol(self,raw):
        require(type(raw) is bytes,'wrong original input')
        if self.classifier=='octets-mod-alphabet':return int.from_bytes(raw,'big')%len(self.table[0])
        v=(raw[0] if raw else 0) if self.classifier=='first' else (raw[-3] if len(raw)>=3 else 0)
        return v%len(self.table[0])

    def project(self,names):
        wanted=sum(1<<i for i,k in enumerate(self.keys) if k in names)
        partition=(0,)*len(self.table)
        while True:
            groups={};updated=[]
            for row in self.table:
                sig=tuple((partition[s],v&wanted) for s,v in row)
                if sig not in groups:groups[sig]=len(groups)
                updated.append(groups[sig])
            updated=tuple(updated)
            if updated==partition:break
            partition=updated
        table=[None]*len(groups)
        for i,row in enumerate(self.table):
            table[partition[i]]=tuple((partition[s],v&wanted) for s,v in row)
        return Machine(tuple(table),partition[self.initial],self.keys,self.classifier)


class Schedule:
    """Canonical observable requirements for complete lists, latest results and absence."""
    def __init__(self,n,keys,requests,answers):
        require(uint(n) and len(requests)==len(answers),'bad historical projection dimensions')
        names={k:i for i,k in enumerate(keys)};events=defaultdict(list);forced=set()
        def span(a,b,k,yes):
            if a<b and k is not None:
                events[a].append((k,yes,1));events[b].append((k,yes,-1))
        for (head,lo,hi,key,mode),ans in zip(requests,answers,strict=True):
            require(uint(head) and uint(lo) and uint(hi) and lo<=hi<=head<=n and type(key) is bytes,
                    'unbound queried original range')
            k=names.get(key)
            if mode=='full':
                require(type(ans) is list and all(uint(p) and lo<=p<hi for p in ans)
                        and all(a<b for a,b in zip(ans,ans[1:])),'bad full positions')
                cursor=lo
                for p in ans:
                    require(k is not None,'unknown positive key')
                    span(cursor,p,k,False);span(p,p+1,k,True);forced.add(p);cursor=p+1
                span(cursor,hi,k,False)
            else:
                require(mode=='latest' and (ans is None or uint(ans) and lo<=ans<hi),'bad latest witness')
                if ans is not None:
                    require(k is not None,'unknown positive key')
                    span(ans,ans+1,k,True);forced.add(ans);lo=ans+1
                span(lo,hi,k,False)
        points=sorted({0,n,*events});active=[defaultdict(int),defaultdict(int)]
        self.starts=[];self.constraints=[];self.n=n;self.forced=tuple(sorted(forced))
        for at,after in zip(points,points[1:]):
            for k,v,delta in events[at]:
                active[v][k]+=delta
                if not active[v][k]:del active[v][k]
            absent,present=(sum(1<<k for k in values) for values in active)
            require(not (absent&present),'incompatible historical claims')
            if not self.constraints or (present,absent)!=self.constraints[-1]:
                self.starts.append(at);self.constraints.append((present,absent))

    def required(self,a,b):
        i=bisect_left(self.forced,a)
        return i<len(self.forced) and self.forced[i]<b


def advance(rows,states):
    out=0
    while states:
        bit=states&-states;out|=rows[bit.bit_length()-1];states-=bit
    return out


class Abstract:
    def __init__(self,machine,schedule):
        self.m=machine;self.s=schedule
        self.bad=1<<len(machine.table)
        # Instance-local caches avoid retaining a verifier's history across calls.
        self.relation=lru_cache(None)(self._relation)
        self.power=lru_cache(None)(self._power)

    def _relation(self,spec,sym):
        yes,no=spec;rows=[]
        for state in self.m.table:
            targets=0
            for j in (range(len(state)) if sym is None else (sym,)):
                successor,labels=state[j]
                if labels&yes!=yes or labels&no:
                    targets|=self.bad
                else:
                    targets|=1<<successor
            rows.append(targets)
        return (*rows,self.bad)

    def _power(self,spec,h):
        if h==0:return self.relation(spec,None)
        base=self.power(spec,h-1)
        return tuple(advance(base,v) for v in base)

    def hidden(self,lo,hi,states):
        if self.s.required(lo,hi):return None
        ri=bisect_right(self.s.starts,lo)-1
        while lo<hi:
            spec=self.s.constraints[ri]
            stop=min(hi,self.s.starts[ri+1]) if ri+1<len(self.s.starts) else hi
            width=stop-lo
            while width:
                bit=width&-width
                states=advance(self.power(spec,bit.bit_length()-1),states)
                if states&self.bad:return None
                width-=bit
            lo=stop;ri+=1
        return states

    def opened(self,p,raw,states):
        idx=bisect_right(self.s.starts,p)-1
        result=advance(self.relation(self.s.constraints[idx],self.m.symbol(raw)),states)
        return None if result&self.bad else result


def prepare(machine,n,requests,answers):
    schedule=Schedule(n,machine.keys,requests,answers)
    q=machine.project({r[3] for r in requests})
    return Abstract(q,schedule)


def make(source,raw,machine,requests,answers):
    """Exact minimum byte wire in the literal hidden/open/split format for this source."""
    n=len(raw);run=prepare(machine,n,requests,answers)
    initial=1<<run.m.initial
    if not n:return b'H',dict(states=len(run.m.table),dp_entries=0,opened=[])
    if run.hidden(0,n,initial) is not None:
        return b'H',dict(states=len(run.m.table),dp_entries=0,opened=[])
    @lru_cache(None)
    def wildcard(a,w):
        if w==1:
            spec=run.s.constraints[bisect_right(run.s.starts,a)-1]
            return run.relation(spec,None)
        l=split_size(w);first=wildcard(a,l);then=wildcard(a+l,w-l)
        return tuple(advance(then,states) for states in first)
    forced=lru_cache(None)(run.s.required)
    @lru_cache(None)
    def opt(a,w,enter):
        result={}
        def update(exit,cost,action):
            if exit is not None and (exit not in result or cost<result[exit][0]):
                result[exit]=cost,action
        hidden=None if forced(a,a+w) else advance(wildcard(a,w),enter)
        if hidden is not None and hidden&run.bad:hidden=None
        update(hidden,1 if w==n else 33,b'H')
        if w==1:
            v=raw[a];out=run.opened(a,v,enter)
            update(out,1+len(varint(len(v)))+len(v),b'L')
        else:
            left=split_size(w)
            for middle,(lc,_) in opt(a,left,enter).items():
                for out,(rc,_) in opt(a+left,w-left,middle).items():
                    update(out,1+lc+rc,middle)
        return result
    choices=opt(0,n,initial)
    require(choices,'claims contradicted by actual original execution')
    exit=min(choices,key=lambda s:choices[s][0]);wire=bytearray();opened=[]
    def emit(a,w,state,end):
        _,decision=opt(a,w,state)[end]
        if decision==b'H':
            wire.extend(b'H')
            if w!=n:wire.extend(source.subroot(a,w))
        elif decision==b'L':
            v=raw[a];wire.extend(b'L'+varint(len(v))+v);opened.append(a)
        else:
            wire.extend(b'B');l=split_size(w)
            emit(a,l,state,decision);emit(a+l,w-l,decision,end)
    emit(0,n,initial,exit)
    assert len(wire)==choices[exit][0]
    return bytes(wire),dict(states=len(run.m.table),dp_entries=opt.cache_info().currsize,opened=opened)


def read(root,n,machine,requests,answers,packet):
    require(digest(root) and type(packet) is bytes,'invalid original root or proof')
    run=prepare(machine,n,requests,answers);r=Reader(packet);opened={};counts=[0,0]
    def walk(a,w,states):
        op=r.take(1)
        if op==b'H':
            out=run.hidden(a,a+w,states)
            require(out is not None,'hidden original region admits an incorrect requested answer')
            counts[0]+=int(w!=n)
            return (root if w==n else r.take(32)),out
        if op==b'L':
            require(w==1,'nonterminal original open')
            raw=r.take(natural(r));out=run.opened(a,raw,states)
            require(out is not None,'opened record disagrees with a requested original observation')
            opened[a]=raw
            return TreeHash.leaf(raw),out
        require(op==b'B' and w>1,'bad native expression opcode')
        left=split_size(w);x,m=walk(a,left,states);y,t=walk(a+left,w-left,m)
        counts[1]+=1
        return TreeHash.join(x,y),t
    if n:actual,_=walk(0,n,1<<run.m.initial)
    else:
        require(r.take(1)==b'H','noncanonical empty source')
        actual=TreeHash.empty
    r.done()
    require(actual==root and set(run.s.forced)<=opened.keys(),'incorrect native historical root or omitted result')
    results=[]
    for req,ans in zip(requests,answers,strict=True):
        p=ans if req[-1]=='full' else ([] if ans is None else [ans])
        results.append([(i,opened[i]) for i in p])
    return results,dict(opened=sorted(opened),opened_raw_bytes=sum(map(len,opened.values())),hidden_digests=counts[0],
                        branch_checks=counts[1],policy_states=len(machine.table),observer_states=len(run.m.table),
                        relation_powers=run.power.cache_info().currsize)
