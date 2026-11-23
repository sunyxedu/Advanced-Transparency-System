"""Compile original label-determined BI/BG2 hash expressions with raw leaf digests as typed input variables."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from struct import pack
from unittest.mock import patch

import age_hash_forest
import birth_registry
import causal_graph_cells
import checkpoint_manifest
import ct_cold_disclosure
import nested_binary_control
import nested_postings
import nested_terminal
import single_posting_merkle
from packed_digit_runs import require
import shared_window_genesis as genesis


# Offsets of full digest fields in each original hash preimage. Other fields
# include timestamps/positions, counts, scopes and routes, fixed by the public trace.
OFFSETS={b'NPATOM01':(16,), b'NPJOIN01':(32,88), b'NPEND001':(32,),
         b'NPEND002':(44,76,144,176), b'NPBHEAD1':(44,76),
         b'BMLEAF01':(56,), b'BMFORK01':(9,41), b'BRleaf01':(96,128),
         b'BRheads1':(40,72), b'MGchain1':(88,120), b'AFnode01':(41,73),
         b'AFlink01':(41,73), b'AFroot01':(48,)}
NAMES=(age_hash_forest,birth_registry,causal_graph_cells,ct_cold_disclosure,nested_binary_control,
       nested_postings,nested_terminal,single_posting_merkle)


@dataclass(frozen=True)
class Gate:
    tag:bytes
    parts:tuple
    blocks:int

    @property
    def inputs(self):
        return tuple(x for x in self.parts if type(x) is int)

    def output(self,values):
        return sha256(b''.join(x if type(x) is bytes else values[x] for x in self.parts)).digest()


class Capture:
    def __init__(self,n,seed):
        self.n=n;self.gates=[];self.emitted={};self.seed=sha256(seed).digest()[:20]
        self.seeds=[sha256(b'BlindRaw1'+seed+pack('>Q',i)).digest() for i in range(n)]
        self.tokens={v:i for i,v in enumerate(self.seeds)}
        require(len(self.tokens)==n,'repeated symbolic input')
        self.public=set()

    def hash(self,data):
        if data in self.emitted:return self.emitted[data]
        tag=data[:8];allowed=OFFSETS.get(tag,())
        if len(data)==57 and data[0]==0:tag=b'group-ref';allowed=(25,)
        if len(data)==65 and data[0]==1:tag=b'raw-join';allowed=(1,33)
        offsets=[(p,self.tokens[data[p:p+32]]) for p in allowed if data[p:p+32] in self.tokens]
        # Fail closed if a future encoding puts a source-dependent word in another slot.
        recognized={p for p,_ in offsets}
        require(all(data[p:p+32] not in self.tokens or p in recognized for p in range(len(data)-31)),
                'unrecognized native hash field')
        if not offsets:
            digest=sha256(data);value=digest.digest()
            self.public.add(value)
            return digest
        value=b'BHid'+self.seed+pack('>Q',len(self.gates))
        require(value not in self.tokens and value not in self.public,'symbolic digest collision')
        parts=[];last=0
        for p,i in offsets:
            if p>last:parts.append(data[last:p])
            parts.append(i);last=p+32
        if last<len(data):parts.append(data[last:])
        token=Symbol(value)
        self.emitted[data]=token
        self.tokens[value]=self.n+len(self.gates)
        self.gates.append(Gate(tag,tuple(parts),(len(data)+72)//64))
        return token


@dataclass(frozen=True)
class Symbol:
    value:bytes
    def digest(self):return self.value


class Program:
    def __init__(self,labels,dates,policy,roles,*,seed=b'default',selected=None):
        n=len(labels)
        require(dates==sorted(set(dates)) and (not dates and not n or dates and dates[-1]==n),'wrong native calendar')
        capture=Capture(n,seed);roots={}
        selected=set(range(len(dates)+1)) if selected is None else set(selected)
        require(selected<=set(range(len(dates)+1)),'invalid old native selector')
        with ExitStack() as stack:
            for module in NAMES:stack.enter_context(patch.object(module,'sha256',capture.hash))
            bi=genesis.BinaryIndex() if 'ordinary' in roles else None
            group=genesis.GroupIndex(policy) if 'grouped' in roles else None
            def stop(e):
                if e in selected:
                    for name,index in [('ordinary',bi),('grouped',group)]:
                        if index is not None:roots[name,e]=index.root
            stop(0);a=0
            for epoch,end in enumerate(dates,1):
                if bi is not None:
                    at=a
                    def next_labels(batch):
                        nonlocal at
                        old=at;at+=len(batch);return labels[old:at]
                    bi.frame(a,end,labels,capture.seeds,next_labels,set(),{},transport_batch=256)
                    require(at==end,'incomplete original emission frame')
                if group is not None:
                    _,pairs=checkpoint_manifest.from_leaves(bytes(32),a,capture.seeds[a:end],labels[a:end])
                    group.append(pairs)
                stop(epoch);a=end
        sources={k:capture.tokens.get(h,h) for k,h in roots.items()}
        needed=set();todo=[x for x in sources.values() if type(x) is int]
        while todo:
            i=todo.pop()
            if i in needed:continue
            needed.add(i)
            if i>=n:todo.extend(capture.gates[i-n].inputs)
        self.positions=sorted(i for i in needed if i<n);renumber={i:j for j,i in enumerate(self.positions)}
        self.gates=[]
        for j,gate in enumerate(capture.gates,n):
            if j in needed:
                renumber[j]=len(self.positions)+len(self.gates)
                self.gates.append(Gate(gate.tag,tuple(renumber[x] if type(x) is int else x for x in gate.parts),gate.blocks))
        self.outputs={k:renumber[x] if type(x) is int else x for k,x in sources.items()}

    def complete(self,leaves):
        values=[leaves[i] for i in self.positions]
        for gate in self.gates:values.append(gate.output(values))
        return values,self.result(values)

    def result(self,values):
        return {k:values[v] if type(v) is int else v for k,v in self.outputs.items()}


def handoff(program,leaves,inside,*,known_positions=()):
    """Demonstrate the boundary semantics without treating the source-supplied cut as authenticated."""
    known=set(known_positions)
    n=len(program.positions);inside=set(inside)
    true,answers=program.complete(leaves)
    available={i:true[i] for i,p in enumerate(program.positions) if p in known}
    outputs={v for v in program.outputs.values() if type(v) is int}
    needed={i for j,g in enumerate(program.gates,n) if j not in inside for i in g.inputs} | outputs
    crossing=(needed&inside)-available.keys()
    for i in crossing:available[i]=true[i]
    for j,g in enumerate(program.gates,n):
        if j in inside:continue
        available[j]=g.output(available)
    require(program.result(available)==answers,'incorrect native handoff')
    return sorted(crossing),answers


def encode(program,raw_size,assignment):
    from io import BytesIO
    out=BytesIO();raw_count=len(program.positions)
    reg={i:p for i,p in enumerate(program.positions)}
    nodes=sorted(v for v in assignment.prover if v>=raw_count)
    put=lambda n:out.write(pack('>I',n))
    put(len(nodes))
    for i,j in enumerate(nodes):
        gate=program.gates[j-raw_count];put(len(gate.parts))
        for arg in gate.parts:
            if type(arg) is int:
                out.write(b'\1');put(reg[arg])
            else:
                out.write(b'\0');put(len(arg));out.write(arg)
        reg[j]=raw_size+i
    boundary=sorted(assignment.sent)
    put(len(boundary))
    for j in boundary:put(reg[j])
    return out.getvalue(),boundary


def placement(program,known,prover,local,transfer,*,recompute=False):
    from native_placement_cut import solve
    n=len(program.positions);sources=set(range(n))
    unknown={i for i,p in enumerate(program.positions) if p not in known}
    targets={v for v in program.outputs.values() if type(v) is int}
    p=[0]*n+[g.blocks*prover for g in program.gates]
    c=[0]*n+[g.blocks*local for g in program.gates]
    t=[0 if i in targets or (i<n and i not in unknown) else transfer for i in range(len(p))]
    return solve([() for _ in range(n)]+[g.inputs for g in program.gates],p,c,t,outputs=targets,
                 private=unknown,recompute=recompute)


def evaluate_cut(program,assignment,known,values,opened,pins):
    raw_count=len(program.positions)
    available={i:known[p] for i,p in enumerate(program.positions) if p in known}
    seen={}
    for k,j in program.outputs.items():
        h=pins[k]
        if type(j) is bytes:require(j==h,'different public original root')
        else:require(seen.setdefault(j,h)==h,'incompatible historical target roots')
    for j in sorted(assignment.sent):
        if j in seen:
            available[j]=seen[j]
        elif j not in available:
            h=next(opened,None)
            require(type(h) is bytes and len(h)==32,'missing certified hash value')
            available[j]=h
    require(next(opened,None) is None,'extra certified native hash')
    bound=b''.join(available[j] for j in sorted(assignment.sent))
    require(sha256(b'BHsend01'+bound).digest()==values,'different native proof boundary')
    for j,g in enumerate(program.gates,raw_count):
        if j in assignment.receiver:available[j]=g.output(available)
    require(program.result(available)==pins,'native expressions disagree with original auxiliary pins')
