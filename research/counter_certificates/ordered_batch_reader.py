"""Assign ordered historical evidence windows to two genuine BI views after an optional genesis replay."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from struct import pack

from ct_balance_log import route
import external_prefix_caps as wire
from monotone_graph import Reader
from ordered_view_evidence import Names,OrderedView,read_view
from packed_digit_runs import require
from progressive_bi_source import distinct,frame,replay_answers
from reader_raw_cover import RawCover,read_cover
from reader_record_prices import Records
from term_interval_portfolio import optimum
import shared_issuance_cover as issuances
import shared_window_inputs as raw_pins
from shared_window_service import checked_requests


def elementary(qs,latest,cuts):
    changes=defaultdict(dict)
    for key,lo,hi,last in qs:
        if last:
            answer=latest[key,lo,hi,last]
            require(answer is None or lo<=answer<hi,'alleged latest position outside original window')
            if answer is not None:
                lo=answer
        row=changes[key]
        row[lo]=row.get(lo,0)+1
        row[hi]=row.get(hi,0)-1
    result=[]
    for key in sorted(changes,key=route):
        row=changes[key]
        for cut in cuts:
            row.setdefault(cut,0)
        active=0
        previous=None
        for t in sorted(row):
            if active:
                result.append((key,previous,t))
            active+=row[t]
            previous=t
    return result


def output(questions,latest,segments,answers):
    positions=defaultdict(list)
    bodies={}
    for (name,lo,hi),found in zip(segments,answers,strict=True):
        for p,body in found:
            row=positions[name]
            require(lo<=p<hi and (not row or row[-1]<p) and bodies.setdefault(p,body)==body,
                    'inconsistent original occurrence or body')
            row.append(p)
    result=[]
    for _,_,_,k,lo,hi,last,_ in questions:
        if lo==hi:
            result.append(())
            continue
        p=latest[k,lo,hi,last] if last else None
        ps=positions[k]
        a=bisect_left(ps,p if p is not None else lo)
        b=bisect_left(ps,hi)
        if last:
            require((p is None and a==b) or (p is not None and b==a+1 and ps[a]==p),
                    'unproven latest position or historical absence')
        result.append(tuple((value,bodies[value]) for value in ps[a:b]))
    return tuple(result)


def flags(arms,runs):
    if not arms:
        return b''
    if runs:
        width=max(1,(len(arms).bit_length()+7)//8)
        switch=[i for i in range(1,len(arms)) if arms[i]!=arms[i-1]]
        return bytes([arms[0]])+len(switch).to_bytes(width,'big')+b''.join(i.to_bytes(width,'big') for i in switch)
    out=bytearray((len(arms)+7)//8)
    for i,side in enumerate(arms):
        out[i//8]|=side<<(i%8)
    return bytes(out)


def read_flags(r,m,runs):
    if not m:
        return []
    if not runs:
        bits=r.take((m+7)//8)
        require(m%8==0 or bits[-1] < 1<<(m%8),'extra source selector bits')
        return [(bits[i//8]>>(i%8))&1 for i in range(m)]
    w=max(1,(m.bit_length()+7)//8)
    first=r.number(1)
    n=r.number(w)
    require(first in (0,1) and n<m,'invalid native route runs')
    result=[];prev=0
    for _ in range(n):
        end=r.number(w)
        require(prev<end<m,'nonincreasing source route breakpoint')
        result.extend([first]*(end-prev))
        first^=1;prev=end
    result.extend([first]*(m-prev))
    return result


def posting_inputs(archive,size,questions):
    """Derive the distinct required raw positions from existing true posting trees."""
    roots={}
    latest={}
    for q in questions:
        name,lo,hi,last=q
        if name not in roots:
            dates,versions=archive.versions.get(route(name),((),()))
            at=bisect_right(dates,size)-1
            roots[name]=versions[at].history if at>=0 else None
        if last:
            n=roots[name]
            if n is not None and lo<=n.ref.last and n.ref.first<hi:
                while n.children:
                    left,right=n.children
                    n=right if right.ref.first<hi else left
                latest[q]=n.ref.first if n.ref.first>=lo else None
            else:
                latest[q]=None
    ranges=defaultdict(list)
    for name,lo,hi in elementary(questions,latest,()):
        row=ranges[name]
        if row and row[-1][1]==lo:
            row[-1]=(row[-1][0],hi)
        else:
            row.append((lo,hi))
    positions=set()
    for name,row in ranges.items():
        n=roots[name]
        stack=[n] if n is not None else []
        j=0
        while stack and j<len(row):
            n=stack.pop()
            while j<len(row) and row[j][1]<=n.ref.first:
                j+=1
            if j==len(row) or row[j][0]>n.ref.last:
                continue
            if n.children:
                l,r=n.children
                stack.extend((r,l))
            else:
                positions.add(n.ref.first)
    return latest,positions


class OrderedBatch:
    def __init__(self,data,questions,*,raw_model='whole',raw_archive=None):
        self.data=data
        self.questions=questions
        self.qs=distinct(questions)
        self.names=Names({q[0] for q in self.qs})
        src=data.sources['ordinary']
        self.last=src[1]
        self.size=self.last.state.size
        self.view_width=max(1,(self.last.index.bit_length()+7)//8)
        self.pos_width=max(1,(self.size.bit_length()+7)//8)
        self.latest,self.pool=posting_inputs(data.ordinary,self.size,self.qs)
        self.hints=b''.join((0 if self.latest[q] is None else 1+self.latest[q]).to_bytes(self.pos_width,'big')
                            for q in self.qs if q[3])
        free=defaultdict(list)
        for p in sorted(self.pool):
            for k in {route(name) for name in data.labels[p]}:
                free[k].append(p)
        self.free_by_key=free
        require(raw_model in ('record','whole'),'unknown raw acquisition codec')
        if raw_archive is not None:
            require(raw_model=='record','this historical price archive contains record descriptions')
            self.raw=raw_archive.query(self.size,self.pool)
        else:
            rows=data.raw[:self.size]
            model=Records(rows) if raw_model=='record' else None
            self.raw=RawCover(rows,self.pool,record_model=model)
        require(self.raw.root.digest==self.last.state.raw,'original raw authority differs')
        self.preludes={}

    def prelude(self,allowed):
        mandatory={q[0] for q in self.questions}
        extra=tuple(sorted(set(allowed)-mandatory))
        if extra not in self.preludes:
            ids=sorted(mandatory.union(extra))
            data=self.data
            issued=data.catalogues['ordinary'].prove(ids)
            views=issuances.verify(data.sources['ordinary'],ids,issued)
            pins=checked_requests('ordinary',self.questions,data.sources['ordinary'],views)
            certified={v.size:v.raw for v in views.values()}
            certified[self.size]=self.last.state.raw
            bridges=raw_pins.produce(data.tree,pins,certified,{})
            self.preludes[extra]=wire.encode([extra,issued,bridges])
        return self.preludes[extra]

    def plan(self,pair,h):
        require(len(pair)==2 and 0<pair[0]<pair[1]<=self.last.index,'invalid pair of native views')
        sizes=[self.data.views['ordinary'][e].size for e in pair]
        seg=elementary(self.qs,self.latest,[h,*sizes])
        active=[q for q in seg if q[2]>h]
        if any(q[2]>sizes[1] for q in active):
            return None
        trees=[OrderedView(self.data.ordinary,e,active,self.pool,self.names,free_by_key=self.free_by_key) for e in pair]
        periods=[{(i,k):v for k,v in tree.periods.items()} for i,tree in enumerate(trees)]
        m=len(active)
        run_width=max(1,(m.bit_length()+7)//8)
        forbid=1+sum(v.weight for side in periods for v in side.values())+m*run_width
        best=None
        fees=[tuple(0 if hi<=size else forbid for size in sizes) for _,_,hi in active]
        prelude=self.prelude(pair)
        for runs in (False,True):
            fit=optimum(m,*periods,fees=fees,switch=run_width if runs else 0)
            fixed=(1+run_width if m else 0) if runs else (m+7)//8
            size=8+2*self.view_width+8+len(self.hints)+4+len(prelude)+4+self.raw.cost(h)+fixed+fit.cost
            if best is None or size<best[0]:
                best=size,runs,fit.choices,prelude
        return best,active,trees,periods

    def message(self,pair,h,prepared=None):
        plan,active,trees,_=prepared or self.plan(pair,h)
        size,runs,assign,prelude=plan
        out=bytearray(b'PBordr02' if runs else b'PBordr01')
        for e in pair:
            out.extend(e.to_bytes(self.view_width,'big'))
        out.extend(pack('>Q',h)+self.hints+frame(prelude)+frame(self.raw.encode(h))+flags(assign,runs))
        for side,tree in enumerate(trees):
            use=[i for i,s in enumerate(assign) if side==s]
            if use:
                out.extend(frame(tree.encode(use)))
        require(len(out)==size,'optimized native frontier did not match serialized plan')
        return bytes(out)


def read(source,trust,mapper,questions,packet):
    rules,last,_,_=source
    require(trust.parts[2]==2 and rules.scope==trust.rules().scope,'different original native authority')
    r=Reader(packet)
    tag=r.take(8)
    require(tag in (b'PBordr01',b'PBordr02'),'unknown ordered native proof')
    vw=max(1,(last.index.bit_length()+7)//8)
    pw=max(1,(last.state.size.bit_length()+7)//8)
    pair=r.number(vw),r.number(vw)
    require(0<pair[0]<pair[1]<=last.index,'invalid source view identifiers')
    h=r.number(8)
    qs=distinct(questions)
    latest={}
    for q in qs:
        if q[3]:
            hint=r.number(pw)
            latest[q]=hint-1 if hint else None
    extra,issued,bridges=wire.decode(r.take(r.number(4)))
    require(type(extra) is list and extra==sorted(set(extra)) and all(e in pair for e in extra),'invalid extra openings')
    ids=sorted(set(extra).union(q[0] for q in questions))
    views=issuances.verify(source,ids,issued)
    pins=checked_requests('ordinary',questions,source,views)
    certified={v.size:v.raw for v in views.values()}
    certified[last.state.size]=last.state.raw
    raw_pins.verify(pins,certified,{},bridges)
    rows=read_cover(last.state.size,h,last.state.raw,r.take(r.number(4)))
    # A partition boundary changes the selector count, so both boundary sizes must be public to the reader.
    require(all(e in views for e in pair),'partition boundary lacks genuine native source')
    segments=elementary(qs,latest,[h,*(views[e].size for e in pair)])
    local=[(*q,False) for q in segments if q[2]<=h]
    results={q[:3]:answer for q,answer in replay_answers(trust,mapper,rows,h,local).items()}
    active=[q for q in segments if q[2]>h]
    assigned=read_flags(r,len(active),tag==b'PBordr02')
    names=Names({q[0] for q in qs})
    hashes={}
    for side,e in enumerate(pair):
        part=[q for q,i in zip(active,assigned,strict=True) if i==side]
        if part:
            require(e in views,'native proof used an unlicensed scope')
            values=read_view(views[e],names,rows,r.take(r.number(4)),part,hashes=hashes)
            results.update(zip(part,values,strict=True))
    r.done()
    return output(questions,latest,segments,[results[q] for q in segments])
