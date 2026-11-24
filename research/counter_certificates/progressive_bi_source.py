"""Answer an arbitrary historical batch from one verified BI, selective native proofs and a partial genesis replay."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from check_ct_certified_service import policy
import external_prefix_caps as wire
from monotone_graph import Reader
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import rank_batch_service as native
from reader_raw_cover import RawCover,best_threshold,read_cover
import shared_issuance_cover
import shared_window_inputs
from shared_window_service import checked_requests


def frame(data):
    return pack('>I',len(data))+data


def terminal_queries(last,questions):
    return [[last.index,last.state.size,last.state.raw,name,lo,hi,latest,last.state.mapping]
            for name,lo,hi,latest in questions]


def distinct(questions):
    return sorted({(q[3],q[4],q[5],q[6]) for q in questions if q[4]<q[5]})


def replay_answers(trust,mapper,rows,h,selected):
    if not selected:
        return {}
    driver,wasm=mapper
    require(sha256(Path(wasm).read_bytes()).digest()==trust.policy,'unapproved genesis mapper')
    names={key for key,*_ in selected}
    positions=defaultdict(list)
    with policy(driver,wasm,trust.policy) as run:
        for start in range(0,h,256):
            end=min(start+256,h)
            mapped=run([rows[p] for p in range(start,end)])
            require(len(mapped)==end-start,'incomplete source mapping')
            for p,keys in enumerate(mapped,start):
                for key in names.intersection(keys):
                    positions[key].append(p)
    result={}
    for key,lo,hi,latest in selected:
        ps=positions[key]
        a,b=bisect_left(ps,lo),bisect_left(ps,hi)
        result[key,lo,hi,latest]=tuple((p,rows[p]) for p in ps[max(a,b-1) if latest else a:b])
    return result


class Batch:
    def __init__(self,original,questions):
        self.original=original
        self.source=original.sources['ordinary']
        last=self.source[1]
        self.qs=distinct(questions)
        ids=sorted({q[0] for q in questions})
        issued=original.catalogues['ordinary'].prove(ids)
        views=shared_issuance_cover.verify(self.source,ids,issued)
        pins=checked_requests('ordinary',questions,self.source,views)
        certified={s.size:s.raw for s in views.values()}
        certified[last.state.size]=last.state.raw
        bridges=shared_window_inputs.produce(original.tree,pins,certified,{})
        self.prelude=wire.encode([issued,bridges])

        needed=set()
        req=[]
        self.parts={}
        for name,lo,hi,latest in self.qs:
            q=(name,lo,hi,latest)
            packet,_=native.build(original,terminal_queries(last,[q]),external_bodies=True,wanted_out=needed)
            tag,_,directory,program=wire.decode(packet)
            require(tag==b'RBviews2','unexpected native program')
            dkey=('dir',name)
            pkey=('prog',q)
            require(self.parts.setdefault(dkey,directory)==directory,'ambiguous terminal key opening')
            self.parts[pkey]=program
            req.append((dkey,pkey))
        self.raw=RawCover(original.raw[:last.state.size],needed)
        require(self.raw.root.digest==last.state.raw,'publisher raw differs from strict endpoint')
        self.h,self.tariffs=best_threshold(self.raw,[q[2] for q in self.qs],req,
                                            {k:4+len(v) for k,v in self.parts.items()})

    def message(self,h=None,*,joint=False):
        h=self.h if h is None else h
        active=[q for q in self.qs if q[2]>h]
        out=bytearray(b'PBjoin01' if joint else b'PBsplit1')
        out.extend(pack('>Q',h))
        out.extend(frame(self.prelude))
        raw=self.raw.encode(h)
        out.extend(frame(raw))
        if joint and active:
            packet,_=native.build(self.original,terminal_queries(self.source[1],active),external_bodies=True)
            _,_,directory,program=wire.decode(packet)
            out.extend(frame(directory)+frame(program))
        elif not joint:
            for name in sorted({q[0] for q in active}):
                out.extend(frame(self.parts['dir',name]))
            for q in active:
                out.extend(frame(self.parts['prog',q]))
            if h in self.tariffs:
                require(len(out)==24+len(self.prelude)+self.tariffs[h],'nonadditive serialized price')
        return bytes(out)


def read(source,trust,mapper,questions,packet):
    p,last,_,_=source
    require(trust.parts[2]==2 and p.scope==trust.rules().scope,'different cumulative original BI authority')
    r=Reader(packet)
    tag=r.take(8)
    require(tag in (b'PBjoin01',b'PBsplit1'),'unknown original BI reader')
    h=r.number(8)
    issued,bridges=wire.decode(r.take(r.number(4)))
    ids=sorted({q[0] for q in questions})
    views=shared_issuance_cover.verify(source,ids,issued)
    pins=checked_requests('ordinary',questions,source,views)
    certified={s.size:s.raw for s in views.values()}
    certified[last.state.size]=last.state.raw
    shared_window_inputs.verify(pins,certified,{},bridges)
    rows=read_cover(last.state.size,h,last.state.raw,r.take(r.number(4)))
    qs=distinct(questions)
    local=[q for q in qs if q[2]<=h]
    active=[q for q in qs if q[2]>h]
    answers=replay_answers(trust,mapper,rows,h,local)
    final=last.state

    def consume(subset,directory,program):
        targets=terminal_queries(last,subset)
        anchors,by_name=native.requests_at(targets,{last.index:final},final)
        got,_=native.read_program(final,targets,anchors,by_name,directory,program,supplied_rows=rows)
        answers.update(zip(subset,got,strict=True))

    if active and tag==b'PBjoin01':
        consume(active,r.take(r.number(4)),r.take(r.number(4)))
    elif tag==b'PBsplit1':
        directories={key:r.take(r.number(4)) for key in sorted({q[0] for q in active})}
        for q in active:
            consume([q],directories[q[0]],r.take(r.number(4)))
    r.done()
    return tuple(answers[q[3],q[4],q[5],q[6]] if q[4]<q[5] else () for q in questions)


def verify_authority(trust,image,host,notes,receipt,signed):
    with TemporaryDirectory() as d:
        path=Path(d)/'BI.receipt'
        path.write_bytes(receipt)
        return binary.verify_source(trust,image,[path],host,signed,notes)


def replay_native(source,trust,notes,signed,questions,dates,rows,mapper):
    from lifetime_first_raw import replay_rows
    from shared_manifest_source import Carry
    p,last,_,_=source
    require(trust.parts[2]==2 and trust.rules().scope==p.scope and last.index==len(dates)
            and last.state.size==len(rows),'wrong original BI-backed source')
    authenticated=Carry(trust,last.state.size,last.index,last.vm)
    answers,projection=replay_rows(trust,signed,notes,questions,dates,rows,mapper,licensed=authenticated)
    require(projection.binary[0].scope==p.scope and projection.binary[1:]==source[1:],
            'raw replay did not reach the original BI endpoint and issued history')
    return answers,projection

def cold_read(trust,image,host,notes,mapper,questions,packet):
    from shared_window_genesis import records
    if packet[:4]==b'PBE2':
        reader=Reader(packet[4:])
        source_fields=transport(reader.take(reader.number(4)))
        sections=transport(reader.take(reader.number(4)))
        require(type(source_fields) is list and len(source_fields)==2 and type(sections) is list
                and len(sections)==2 and all(type(v) is bytes for v in sections),'invalid raw-separated native packet')
        require(sections[0][:8] in (b'PBmulti2',b'PBsweep1',b'PBsweep2'),'unsupported separated native program')
        raw=reader.take(len(reader.data)-reader.at)
        fields=[b'PBcold01',*source_fields,sections[0]+frame(raw)+sections[1]]
    elif packet[:4]==b'PBJ1':
        reader=Reader(packet[4:])
        source_fields=transport(reader.take(reader.number(4)))
        payload=transport(reader.take(len(reader.data)-reader.at))
        require(type(source_fields) is list and len(source_fields)==2 and type(payload) is list and len(payload)==2,
                'bad separately transported original source or query')
        fields=[payload[0],*source_fields,payload[1]]
    else:
        fields=transport(packet)
    require(type(fields) is list and len(fields)==4 and type(fields[1]) is bytes,'invalid original BI session')
    tag,receipt,signed,body=fields
    require(tag in (b'RBcold01',b'PBcold01',b'PBreplay1'),'different required original BI authority')
    source=verify_authority(trust,image,host,notes,receipt,signed)
    if tag==b'RBcold01':
        return native.read(source,questions,body)[0]
    if tag==b'PBcold01':
        if body[:8] in (b'PBsweep1',b'PBsweep2'):
            from all_cutoff_window_service import read as read_sweep
            return read_sweep(source,trust,mapper,questions,body)
        if body[:8]==b'PBcoord1':
            from coordinate_view_routing import read as read_coordinates
            return read_coordinates(source,trust,mapper,questions,body)
        if body[:8] in (b'PBordr01',b'PBordr02'):
            from ordered_batch_reader import read as read_ordered
            return read_ordered(source,trust,mapper,questions,body)
        if body[:8] in (b'PBmulti1',b'PBmulti2'):
            from progressive_issuer_views import read as read_scopes
            return read_scopes(source,trust,mapper,questions,body)
        return read(source,trust,mapper,questions,body)
    require(mapper is not None,'full native replay requires the original mapper')
    dates,layout,tape=body
    require(type(dates) is list and dates and source[1].index==len(dates)
            and dates[-1]==source[1].state.size,'invalid full original BI replay range')
    values=records(tape,layout,source[1].state.size)
    answers,_=replay_native(source,trust,notes,signed,questions,dates,values,mapper)
    return answers
