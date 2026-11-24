"""Route the whole raw-coordinate demand with compressed absolute switch positions."""

from bisect import bisect_left
from collections import defaultdict
from itertools import accumulate
from struct import pack

from ct_semantic_index import varint
from monotone_graph import Reader
from ordered_batch_reader import elementary,output
from ordered_view_evidence import Names,OrderedView,read_view
from packed_digit_runs import require
from progressive_bi_source import distinct,frame,replay_answers
from reader_raw_cover import read_cover
from term_interval_portfolio import optimum,Period
import external_prefix_caps as wire
import shared_issuance_cover as issuances
import shared_window_inputs as raw_pins
from shared_window_service import checked_requests


def number(r,maximum):
    raw=bytearray()
    result=0
    while len(raw)<max(1,(maximum.bit_length()+6)//7):
        b=r.number(1)
        result|=(b&127)<<(7*len(raw))
        raw.append(b)
        if b<128:
            require(result<=maximum and bytes(raw)==varint(result),'invalid absolute switch rank')
            return result
    raise ValueError('oversized absolute switch rank')


def clipped(qs,latest,h,sizes):
    seg=elementary(qs,latest,(h,*sizes))
    return [q for q in seg if q[2]<=h],[q for q in seg if q[2]>h]


def coordinate_plan(batch,pair,h):
    require(0<pair[0]<pair[1]<=batch.last.index and 0<=h<=batch.size,'invalid original replay or native views')
    sizes=[batch.data.views['ordinary'][e].size for e in pair]
    _,active=clipped(batch.qs,batch.latest,h,sizes)
    if any(q[2]>sizes[-1] for q in active):
        return None
    views=[OrderedView(batch.data.ordinary,e,active,batch.pool,batch.names,coordinates=True,free_by_key=batch.free_by_key) for e in pair]
    offsets=[0,*accumulate(b-a for _,a,b in active)]
    extent=offsets[-1]
    edges=set(offsets)
    for tree in views:
        for period in tree.periods.values():
            edges.update((period.first,period.last+1))
    points=sorted(edges)
    rank={p:i for i,p in enumerate(points)}
    periods=[{(side,k):Period(rank[v.first],rank[v.last+1]-1,v.weight) for k,v in view.periods.items()}
             for side,view in enumerate(views)]
    switch_at=[len(varint(p)) for p in points[:-1]]
    limit=1+sum(p.weight for side in periods for p in side.values())+sum(switch_at)
    fees=[]
    for j,(_,a,b) in enumerate(active):
        fees.extend([(limit if b>sizes[0] else 0,0)]*(rank[offsets[j+1]]-rank[offsets[j]]))
    fit=optimum(len(fees),*periods,fees=fees,switch_at=switch_at)
    changes=[points[i] for i in range(1,len(fees)) if fit.choices[i]!=fit.choices[i-1]]
    first=fit.choices[0] if fees else 0
    runs=tuple(zip([0,*changes],[*changes,extent])) if fees else ()
    prelude=batch.prelude(pair)
    total=8+2*batch.view_width+8+len(batch.hints)+4+len(prelude)+4+batch.raw.cost(h)+fit.cost+(2 if fees else 0)
    return total,views,first,runs,prelude,(len(fees),extent)


def message(batch,pair,h,plan):
    total,views,first,runs,prelude,_=plan
    out=bytearray(b'PBcoord1')
    for e in pair:
        out.extend(e.to_bytes(batch.view_width,'big'))
    out.extend(pack('>Q',h)+batch.hints+frame(prelude)+frame(batch.raw.encode(h)))
    if runs:
        out.append(first)
        for a,_ in runs[1:]:
            out.extend(varint(a))
        out.append(0)
    for side,view in enumerate(views):
        owned=runs[side^first::2]
        if owned:
            out.extend(frame(view.encode_ranges(owned)))
    require(len(out)==total,'absolute switch program differs from its optimum tariff')
    return bytes(out)


def split_runs(active,extent,first,ends):
    require(not extent or ends and ends[-1]==extent,'incomplete source runs')
    assigned=[[],[]]
    i=0
    base=0
    for k,lo,hi in active:
        pos=lo
        while pos<hi:
            until=min(hi,pos+ends[i]-base)
            require(until>pos,'empty source run')
            side=first^(i&1)
            parts=assigned[side]
            if parts and parts[-1][0]==k and parts[-1][2]==pos:
                parts[-1]=(k,parts[-1][1],until)
            else:
                parts.append((k,pos,until))
            base+=until-pos
            pos=until
            if base==ends[i]:
                i+=1
    require(base==extent and i==len(ends),'source runs missed a required original coordinate')
    return assigned


def read(source,trust,mapper,questions,packet):
    _,last,_,_=source
    require(trust.parts[2]==2 and source[0].scope==trust.rules().scope,'wrong original BI authority')
    r=Reader(packet)
    require(r.take(8)==b'PBcoord1','unknown absolute-coordinate proof')
    vw=max(1,(last.index.bit_length()+7)//8)
    pw=max(1,(last.state.size.bit_length()+7)//8)
    pair=r.number(vw),r.number(vw)
    require(0<pair[0]<pair[1]<=last.index,'invalid two original views')
    h=r.number(8)
    qs=distinct(questions)
    latest={}
    for q in qs:
        if q[3]:
            v=r.number(pw)
            latest[q]=v-1 if v else None
    extra,issued,bridges=wire.decode(r.take(r.number(4)))
    require(type(extra) is list and extra==sorted(set(extra)) and all(e in pair for e in extra),'bad view opening')
    ids=sorted(set(extra).union(q[0] for q in questions))
    views=issuances.verify(source,ids,issued)
    require(all(e in views for e in pair),'missing covering native views')
    pins=checked_requests('ordinary',questions,source,views)
    certified={v.size:v.raw for v in views.values()}
    certified[last.state.size]=last.state.raw
    raw_pins.verify(pins,certified,{},bridges)
    rows=read_cover(last.state.size,h,last.state.raw,r.take(r.number(4)))
    local,active=clipped(qs,latest,h,[views[e].size for e in pair])
    extent=sum(b-a for _,a,b in active)
    ends=[]
    first=0
    if extent:
        first=r.number(1)
        require(first in (0,1),'invalid initial covering view')
        while True:
            p=number(r,extent)
            if not p:
                break
            require((not ends or ends[-1]<p) and p<extent,'wrong source-switch position')
            ends.append(p)
        ends.append(extent)
    assigned=split_runs(active,extent,first,ends)
    names=Names(q[0] for q in qs)
    verified=replay_answers(trust,mapper,rows,h,[(*q,False) for q in local])
    parts={q[:3]:ans for q,ans in verified.items()}
    hashes={}
    for e,sub in zip(pair,assigned,strict=True):
        if sub:
            require(all(hi<=views[e].size for _,_,hi in sub),'source does not cover assigned window')
            results=read_view(views[e],names,rows,r.take(r.number(4)),sub,hashes=hashes)
            parts.update(zip(sub,results,strict=True))
    seg=sorted(parts,key=lambda q:(q[0],q[1],q[2]))
    return output(questions,latest,seg,[parts[q] for q in seg])
