"""Check exact first-use POST terms at each true issuance against complete canonical history trees."""

from collections import Counter,defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

from build_fused_frequency import AREA
from incidence_merkle import post_split
from packed_digit_runs import require


def combine(a,b):return sha256(b'IncPost1'+a+b).digest()


@dataclass
class Peak:
    height:int
    root:bytes
    last:int
    previous:object
    ready:bytes|None=None


class CounterDAG:
    def __init__(self,mode):
        self.mode=mode
        self.keys={}
        self.serial=0
        self.all={}
        self.hashed=self.lookups=self.peak_cache=self.transitions=0

    def step(self,groups):
        degree=Counter(p for values in groups.values() for p,_ in values)
        pairs={}
        first={}
        classes={}
        def join(a,b,last):
            key=(a,b)
            assert degree[last]>0
            if self.mode in ('local','global') and degree[last]>1:
                self.lookups+=1
                if self.mode=='global' and key in self.all:return self.all[key]
                if key in pairs:return pairs[key]
                result=combine(a,b);pairs[key]=result
                if self.mode=='global':self.all[key]=result
            else:result=combine(a,b)
            self.hashed+=1
            return result
        def root(peak):
            if peak.ready is None:
                peak.ready=peak.root if peak.previous is None else join(root(peak.previous),peak.root,peak.last)
            return peak.ready
        outputs={}
        for key,values in groups.items():
            identity,tip=self.keys.get(key,(0,None))
            signature=tuple(p for p,_ in values)
            cls=classes.setdefault(signature,len(classes))
            cache=(identity,cls)
            if self.mode!='plain' and cache in first:
                self.keys[key],outputs[key]=first[cache]
                continue
            self.transitions+=1
            for p,raw in values:
                val=sha256(b'IncAtom1'+p.to_bytes(8,'big')+raw).digest()
                h=0
                while tip is not None and tip.height==h:
                    val=join(tip.root,val,p);h+=1;tip=tip.previous
                tip=Peak(h,val,p,tip)
            self.serial+=1
            state=self.serial,tip
            self.keys[key]=state;outputs[key]=root(tip)
            first[cache]=state,outputs[key]
        self.peak_cache=max(self.peak_cache,len(self.all) if self.mode=='global' else len(pairs))
        return outputs


def oracle(seq):
    pairs=set()
    def go(a,b):
        if b-a==1:
            p,raw=seq[a];return sha256(b'IncAtom1'+p.to_bytes(8,'big')+raw).digest()
        m=a+post_split(b-a)
        l,r=go(a,m),go(m,b)
        pairs.add((l,r));return combine(l,r)
    return go(0,len(seq)),pairs


def audit(batches):
    clocks={k:CounterDAG(k) for k in ('plain','cohort','local','global')}
    old=set();streams=defaultdict(list);edges=0
    for groups in batches:
        needed=set();expected={};lower=0
        for k,values in groups.items():
            streams[k].extend(values);edges+=len(values)
            out,sub=oracle(streams[k]);expected[k]=out;needed.update(sub)
        lower=len(needed-old)
        for name,impl in clocks.items():
            prior=impl.hashed
            assert impl.step(groups)==expected
            if name in ('local','global'):
                assert impl.hashed-prior==lower
        old.update(needed)
    return dict(postings=edges,distinct_in_all_published_roots=len(old),
                modes={k:{'hashes':a.hashed,'lookups':a.lookups,'peak_memo':a.peak_cache,'distinct_transitions':a.transitions}
                       for k,a in clocks.items()})


def examples():
    from fused_frequency_source import original
    rows={}
    for case,n in [('sabre',16),('sabre',464),('go',144)]:
        ref=original(case,n)
        rows[case+str(n)]=audit([dict(f.groups) for f in ref.frames])
    digest=lambda p:sha256(p.to_bytes(4,'big')).digest()
    # Four possible subsets of two names at each row and three genuine publication layouts.
    cases=0
    for masks in product(range(4),repeat=4):
        for ends in [(1,2,3,4),(1,4),(2,4)]:
            groups=[];a=0
            for b in ends:
                d=defaultdict(list)
                for p in range(a,b):
                    for key in (0,1):
                        if masks[p]>>key&1:d[key].append((p,digest(p)))
                groups.append(d);a=b
            audit(groups);cases+=1
    # Distinct historical prefixes and common fresh suffixes test partial sharing beyond whole-state aliases.
    sets=[];last=0
    for e in range(8):
        batch=defaultdict(list)
        for p in range(last,last+64):
            for k in range(32):
                if e>0 or p%32==k:batch[k].append((p,digest(p)))
        sets.append(batch);last+=64
    rows['divergent-then-shared']=audit(sets)
    out=dict(exhaustive_calendars=cases,examples=rows)
    (AREA/'post-dag.json').write_text(json.dumps(out,indent=2)+'\n')
    print(json.dumps(out),flush=True)


if __name__=='__main__':examples()
