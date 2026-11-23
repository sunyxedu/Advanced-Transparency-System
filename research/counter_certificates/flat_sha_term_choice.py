"""Minimum actually different SHA-256 prefix computations when choosing an ordinary or a hot root at each issue."""

from hashlib import sha256
from struct import pack

from flat_sha_midstate import EMPTY,padded
from term_interval_portfolio import Period,optimum


class Terms:
    def __init__(self):
        self.terms={}

    def add(self,raw,required):
        state=0
        message=padded(raw)
        for start in range(0,len(message),64):
            edge=state,message[start:start+64]
            state=self.terms.setdefault(edge,len(self.terms)+1)
            required.add(state)
        return sha256(raw).digest()


def optimal_sets(left,right):
    if len(left)!=len(right):
        raise ValueError("different publication ranges")
    left_seen={};right_seen={}
    for i,(a,b) in enumerate(zip(left,right)):
        for table,active in ((left_seen,a),(right_seen,b)):
            for t in active:
                table[t]=table.get(t,0)|(1<<i)
    common=left_seen.keys()&right_seen.keys()
    if any(not left_seen[k]&right_seen[k] for k in common):
        raise ValueError("domain-shared compressor term is not compulsory")
    left_only={k:v for k,v in left_seen.items() if k not in common}
    right_only={k:v for k,v in right_seen.items() if k not in common}
    def period(mask):
        a=(mask&-mask).bit_length()-1;b=mask.bit_length()-1
        return Period(a,b) if b-a+1==mask.bit_count() else None
    a={k:period(v) for k,v in left_only.items()}
    b={k:period(v) for k,v in right_only.items()}
    h=len(left)
    if all(x is not None for x in a.values()) and all(x is not None for x in b.values()):
        opt=optimum(h,a,b);cost=opt.cost+len(common);choices=opt.choices;method="native interval cover"
    else:
        # Literal prefix repeat after a gap is possible when a changing hash still has the same first few bytes.
        from rank_integer_flow import SparseClosure
        model=SparseClosure();epochs=[model.node(0) for _ in range(h)]
        for j,(masks,weight) in enumerate(((left_only,1),(right_only,-1))):
            for mask in masks.values():
                term=model.node(weight)
                while mask:
                    bit=mask&-mask;index=bit.bit_length()-1;mask^=bit
                    model.arcs.append((epochs[index],term) if j==0 else (term,epochs[index]))
        v,side=model.solve(())
        choices=[int(not side[e]) for e in epochs]
        cost=v+len(right_only)+len(common);method="incidence cut"
    paid=set()
    for e,c in enumerate(choices):
        paid.update((left,right)[c][e])
    if len(paid)!=cost:
        raise ArithmeticError("replayed choices do not attain the term optimum")
    return dict(optimum=cost,all_flat=len(left_seen),all_alternative=len(right_seen),mandatory=len(common),
                alternative_dates=sum(choices),changes=sum(x!=y for x,y in zip(choices,choices[1:])),model=method)


def portfolio(archive,profiles,events,bits,order,hot,*,hot_only=False):
    from wide_flat_source_cache import header,policy
    bank=Terms();rule=policy(order)
    tags=("flat","hot_first","hot_last") if hot_only else ("flat","hot_first","hot_last","rolling","aligned_flat")
    cases={tag:[] for tag in tags}
    for (cells,_),(mask,_,_,_) in zip(profiles,events,strict=True):
        desc=header(bits,mask,rule)
        ranked={k:archive.nodes[cells[k]].digest for k in order if k in cells}
        values=list(ranked.values());n=len(values)
        if not n:
            for terms in cases.values():
                terms.append(set())
            continue
        left=set();bank.add(desc+b"".join(values),left);cases["flat"].append(left)
        if hot in ranked:
            comp_header=b"SFcomp01"+desc[8:]+bytes([hot])
            ctx_header=b"SFhotH01"+desc[8:]+bytes([hot])
            common=set()
            comp=bank.add(comp_header+b"".join(v for k,v in ranked.items() if k!=hot),common)
            ctx=bank.add(b"SFctx001"+pack(">IQ",len(ctx_header),n)+ctx_header,common)
            first=common.copy();last=common.copy()
            bank.add(b"SFhot001"+ctx+ranked[hot]+comp,first)
            bank.add(b"SFhot002"+ctx+comp+ranked[hot],last)
        else:
            first=last=left
        cases["hot_first"].append(first);cases["hot_last"].append(last)
        if hot_only:
            continue
        aligned=set();pad=(-(len(desc)+32*(n-1)))%64
        bank.add(b"SFalign1"+desc[8:]+bytes(pad)+b"".join(values),aligned);cases["aligned_flat"].append(aligned)
        chain=set()
        ctx=bank.add(b"SFctx001"+pack(">IQ",len(desc),n)+desc,chain)
        state=EMPTY
        for i,v in enumerate(values):
            tag=b"SFstep01" if i<n-1 else b"SFlast01"+ctx
            state=bank.add(tag+pack(">Q",i)+state+v,chain)
        cases["rolling"].append(chain)
    return {tag:optimal_sets(cases["flat"],rows) for tag,rows in cases.items() if tag!="flat"}
