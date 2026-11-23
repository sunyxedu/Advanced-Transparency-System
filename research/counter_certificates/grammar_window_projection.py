"""Verify historical keyed window answers against a genuine RFC source grammar."""

from collections import defaultdict
from dataclasses import dataclass
from secrets import randbelow

import external_prefix_caps as caps
from packed_digit_runs import require
from vindex_history import uint

FIELD=(1<<127)-1


@dataclass(frozen=True,slots=True)
class Node:
    raw_term: int
    width: int
    children: tuple
    keys: frozenset


class Trace:
    def __init__(self,source,nodes,end,leaf_calls):
        self.source=source
        self.nodes=nodes
        self.end=end
        self.leaf_calls=leaf_calls

    @classmethod
    def from_machine(cls,source,initial,transition):
        """A deterministic transition receives all live state as immutable bytes."""
        require(type(initial) is bytes,'initial mapper state must have canonical byte encoding')
        result=[];memo={};calls=0
        def run(term_id,state):
            nonlocal calls
            key=term_id,state
            if key in memo:return memo[key]
            term=source.nodes[term_id]
            if type(term) is bytes:
                new_state,items=transition(state,term)
                require(type(new_state) is bytes,'noncanonical mapper state')
                keys=frozenset(items)
                require(all(type(k) is bytes for k in keys),'invalid mapper result')
                node=Node(term_id,1,(),keys)
                calls+=1
            else:
                middle,left=run(term[0],state)
                new_state,right=run(term[1],middle)
                node=Node(term_id,source.widths[term_id],(left,right),frozenset())
            i=len(result);result.append(node)
            memo[key]=(new_state,i)
            return new_state,i
        end,_=run(len(source.nodes)-1,initial) if source.nodes else (initial,None)
        return cls(source,result,end,calls)

    @classmethod
    def from_chronological_replay(cls,source,project,*,batch=128):
        """Replay an opaque persistent VM sequentially, without assuming state equivalence."""
        require(type(batch) is int and batch>0,'invalid source transport batch')
        pending=[];projected=[]
        def leaves():
            stack=[len(source.nodes)-1] if source.nodes else []
            while stack:
                i=stack.pop();raw=source.nodes[i]
                if type(raw) is bytes:yield raw
                else:stack.extend(reversed(raw))
        from itertools import islice
        ordered=leaves();position=0
        def step(state,raw):
            nonlocal pending,projected,position
            require(int.from_bytes(state,'big')==position,'unexpected VM cursor')
            if not pending:
                slab=list(islice(ordered,batch))
                names=list(project(slab))
                require(len(slab)==len(names),'incomplete chronological VM run')
                pending=list(reversed(slab));projected=list(reversed(names))
            require(pending and pending.pop()==raw,'VM replay input differs from source')
            position+=1
            return position.to_bytes(8,'big'),projected.pop()
        result=cls.from_machine(source,bytes(8),step)
        require(position==source.size and not pending and next(ordered,None) is None,'incomplete native trace')
        return result

    def at(self,pos):
        require(uint(pos) and pos<self.source.size,'original occurrence outside pinned history')
        i=len(self.nodes)-1
        while self.nodes[i].children:
            left,right=self.nodes[i].children
            w=self.nodes[left].width
            if pos<w:i=left
            else:i,pos=right,pos-w
        node=self.nodes[i]
        return self.source.nodes[node.raw_term],node.keys

    def cover(self,lo,hi):
        require(uint(lo) and uint(hi) and lo<=hi<=self.source.size,'bad historical range')
        out=[]
        def walk(i,start):
            end=start+self.nodes[i].width
            if hi<=start or end<=lo:return
            if lo<=start and end<=hi:out.append(i);return
            left,right=self.nodes[i].children
            walk(left,start);walk(right,start+self.nodes[left].width)
        if lo<hi:walk(len(self.nodes)-1,0)
        return tuple(out)

    def projection(self,weights,mod=None):
        values=[]
        for node in self.nodes:
            if node.children:
                l,r=node.children;v=values[l]+values[r]
            else:
                v=sum(weights.get(k,0) for k in node.keys)
            values.append(v if mod is None else v%mod)
        return values


def compile_obligations(trace,queries,answers,pins):
    """Authenticate public raw heads and exposed row facts, then deduplicate count obligations.

    Public queries are (size, lo, hi, key, mode). Counts carry one integer,
    full reports a list of positions, and latest an optional single position.
    """
    require(len(queries)==len(answers) and all(uint(n) and trace.source.original_root(n)==h for n,h in pins.items()),
            'wrong original historical head or answer count')
    demand={};seen={};atoms={}
    def member(p,k,lo,hi):
        require(uint(p) and lo<=p<hi,'reported position outside requested original interval')
        if p not in atoms:atoms[p]=trace.at(p)
        raw,labels=atoms[p]
        require(k in labels,'reported original does not carry the queried key')
        return raw
    for (n,lo,hi,key,mode),answer in zip(queries,answers,strict=True):
        require(n in pins and uint(lo) and uint(hi) and lo<=hi<=n and type(key) is bytes,
                'unbound query cutoff or key')
        if mode=='full':
            require(type(answer) is list and all(uint(p) for p in answer) and
                    all(a<b for a,b in zip(answer,answer[1:])),'unsorted or duplicate full result')
            for p in answer:member(p,key,lo,hi)
            count=len(answer);lower_bound=True
        elif mode=='latest':
            if answer is not None:
                member(answer,key,lo,hi)
                lo=answer+1
            count=0;lower_bound=True
        else:
            require(mode=='count' and uint(answer) and answer<=hi-lo,'invalid raw occurrence count')
            count=answer;lower_bound=not count
        if lo==hi:
            require(count==0,'nonempty answer to empty interval')
            continue
        keyref=((lo,hi),key)
        require(demand.setdefault(keyref,count)==count,'conflicting original count claims')
        seen[keyref]=seen.get(keyref,False) or lower_bound
    ranges=sorted({w for w,_ in demand});keys=sorted({k for _,k in demand})
    rows={w:i for i,w in enumerate(ranges)};columns={k:i for i,k in enumerate(keys)}
    cells={(rows[w],columns[k]):v for (w,k),v in demand.items()}
    return ranges,keys,cells,all(seen.values()),atoms


def rectangles(cells):
    """Disjoint cover by identical neighborhoods; try both row and column orientations."""
    def groups(flip):
        incident=defaultdict(list)
        for i,j in cells:
            a,b=(j,i) if flip else (i,j)
            incident[a].append(b)
        equal=defaultdict(list)
        for i,neigh in incident.items():equal[tuple(sorted(neigh))].append(i)
        result=[]
        for side,ids in equal.items():
            rows,cols=(side,ids) if flip else (ids,side)
            result.append((tuple(sorted(rows)),tuple(sorted(cols))))
        return result
    return min((groups(False),groups(True)),key=lambda g:(len(g),sum(len(a)+len(b) for a,b in g)))


def certified_reports(trace,queries,answers,pins):
    """Deterministic completeness once each positive lower-bound claim is authenticated."""
    ranges,keys,cells,safe,atoms=compile_obligations(trace,queries,answers,pins)
    require(safe,'an unchecked positive integer is not a proven lower bound')
    cover=[trace.cover(a,b) for a,b in ranges]
    factors=rectangles(cells)
    for rows,cols in factors:
        counts=trace.projection({keys[j]:1 for j in cols})
        for i in rows:
            expected=sum(cells[i,j] for j in cols)
            actual=sum(counts[v] for v in cover[i])
            require(actual==expected,'missing occurrence from a historical window')
    return dict(channels=len(factors),semantic_nodes=len(trace.nodes),projected_nodes=len(factors)*len(trace.nodes),
                cells=len(cells),windows=len(ranges),keys=len(keys),distinct_exposed_originals=len(atoms))


def certified_counts_packed(trace,queries,answers,pins):
    """Deterministic simultaneous counters with their actual multiword size charged."""
    ranges,keys,cells,_,atoms=compile_obligations(trace,queries,answers,pins)
    width=max(1,(trace.source.size.bit_length()+7)//8)
    totals=trace.projection({k:1<<(8*width*j) for j,k in enumerate(keys)})
    expected=defaultdict(list)
    for (i,j),v in cells.items():expected[i].append((j,v))
    for i,(a,b) in enumerate(ranges):
        result=sum(totals[t] for t in trace.cover(a,b)).to_bytes(width*len(keys),'little')
        require(all(int.from_bytes(result[width*j:width*(j+1)],'little')==v for j,v in expected[i]),
                'incorrect packed historical counts')
    return dict(channels=1,semantic_nodes=len(trace.nodes),cells=len(cells),windows=len(ranges),keys=len(keys),
                packed_counter_bits=8*width,packed_node_limbs=sum((v.bit_length()+63)//64 for v in totals),
                distinct_exposed_originals=len(atoms))


def support_packet(cells):
    """An honest 0/1 support factorization in a canonical sparse wire."""
    factors=[[[[i,1] for i in rows],[[j,1] for j in cols]] for rows,cols in rectangles(cells)]
    return caps.encode([b'GRmask01',[[i,j,1] for i,j in sorted(cells)],factors])


def _vector(v,n):
    require(type(v) is list and all(type(t) is list and len(t)==2 and uint(t[0]) and t[0]<n and
            type(t[1]) is int and 0<t[1]<FIELD for t in v) and all(a[0]<b[0] for a,b in zip(v,v[1:])),
            'invalid sparse support vector')
    return tuple((i,c) for i,c in v)


def _support(packet,cells,n,d):
    tag,entries,factors=caps.decode(packet)
    require(tag==b'GRmask01' and type(entries) is list and len(entries)==len(cells) and type(factors) is list,
            'incomplete public query support')
    result={}
    for (i,j),entry in zip(sorted(cells),entries,strict=True):
        require(type(entry) is list and len(entry)==3 and uint(entry[0]) and uint(entry[1]) and entry[:2]==[i,j] and
                type(entry[2]) is int and 0<entry[2]<FIELD,'wrong or zero requested-cell weight')
        result[i,j]=entry[2]
    parsed=[]
    for x in factors:
        require(type(x) is list and len(x)==2,'invalid query factor')
        parsed.append((_vector(x[0],n),_vector(x[1],d)))
    return result,tuple(parsed)


def _trial(trace,keys,cells,cover,weights,factors,beta):
    observed=[0]*len(cover);expected=[0]*len(cover)
    true_mask=[0]*len(cover);factored_mask=[0]*len(cover)
    for (i,j),v in cells.items():
        w=weights[i,j]*beta[j]%FIELD
        expected[i]=(expected[i]+w*v)%FIELD;true_mask[i]=(true_mask[i]+w)%FIELD
    for rows,cols in factors:
        tags={keys[j]:b*beta[j]%FIELD for j,b in cols};total=sum(tags.values())%FIELD
        counts=trace.projection(tags,FIELD)
        for i,a in rows:
            factored_mask[i]=(factored_mask[i]+a*total)%FIELD
            observed[i]=(observed[i]+a*sum(counts[v] for v in cover[i]))%FIELD
    return true_mask==factored_mask and observed==expected


def certified_counts(trace,queries,answers,pins,packet=None,*,rounds=2):
    """Private challenges are sampled only after all transmitted values are fixed."""
    require(type(rounds) is int and rounds>=1,'invalid challenge count')
    ranges,keys,cells,_,atoms=compile_obligations(trace,queries,answers,pins)
    if packet is None:
        weights=dict.fromkeys(cells,1)
        factors=[([(i,1) for i in rows],[(j,1) for j in columns]) for rows,columns in rectangles(cells)]
    else:
        weights,factors=_support(packet,cells,len(ranges),len(keys))
    cover=[trace.cover(a,b) for a,b in ranges]
    for _ in range(rounds):
        beta=[randbelow(FIELD) for _ in keys]
        require(_trial(trace,keys,cells,cover,weights,factors,beta),'incorrect historical counts or support')
    return dict(channels=len(factors),rounds=rounds,semantic_nodes=len(trace.nodes),
                projected_nodes=rounds*len(factors)*len(trace.nodes),cells=len(cells),windows=len(ranges),keys=len(keys),
                distinct_exposed_originals=len(atoms))
