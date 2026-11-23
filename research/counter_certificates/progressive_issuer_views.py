"""Open issued historical views once and route partially replayed queries to the least expensive licensed scopes."""

from collections import defaultdict
from struct import pack

import external_prefix_caps as wire
from monotone_graph import Reader
from packed_digit_runs import require
from progressive_bi_source import distinct,frame,replay_answers,terminal_queries
import rank_batch_service as native
import rank_inferred_batch as rank_program
import rank_envelope_batch as joint
from reader_issuer_choice import optimize
from reader_raw_cover import RawCover,read_cover
from reader_record_prices import Records
import shared_issuance_cover
import shared_window_inputs
from shared_window_service import checked_requests


def at_view(view,e,qs):
    return [[e,view.size,view.raw,k,lo,hi,last,view.mapping] for k,lo,hi,last in qs]


def fields(data,e,qs):
    view=data.views['ordinary'][e]
    requests=at_view(view,e,qs)
    pins,names=native.requests_at(requests,{e:view},view)
    paths=native.directory(data.ordinary,names,derived=True,epoch=e)
    forests={k:data.postings(k,index=e)[1] for k in names}
    positions={k:joint.batch_positions(forest,names[k]) for k,forest in forests.items()}
    needed=set()
    body,_=rank_program.encode(data.tree.at(view.size),forests,names,positions,pins,data.raw,
                               derive_roots=True,bulk=True,external_bodies=True,wanted_out=needed)
    return paths,body,needed


class HistoricalBatch:
    def __init__(self,data,questions,*,menu=None,raw_model='whole'):
        source=data.sources['ordinary']
        last=source[1]
        self.width=max(1,(last.index.bit_length()+7)//8)
        self.data=data
        self.qs=distinct(questions)
        menu=list(range(1,last.index+1)) if menu is None else list(menu)
        require(menu==sorted(set(menu)) and all(0<e<=last.index for e in menu)
                and last.index in menu,'invalid native planning menu')
        self.menu=menu
        mandatory=sorted({q[0] for q in questions})
        self.packets={}
        self.directories={}
        needed=set()
        programs=[]
        prices={}
        for q in self.qs:
            options=[]
            old_targets=None
            for i,e in enumerate(menu):
                if data.views['ordinary'][e].size<q[2]:
                    options.append(None)
                    continue
                directory,program,targets=fields(data,e,[q])
                require(old_targets is None or old_targets==targets,'issued views disagree on old raw positions')
                old_targets=targets
                require(self.directories.setdefault((e,q[0]),directory)==directory,'inconsistent native route')
                self.packets[e,q]=program
                options.append(4+len(program)+self.width)
                prices.setdefault(q[0],[0]*len(menu))[i]=4+len(directory)
            programs.append(options)
            needed.update(old_targets)
        rows=data.raw[:last.state.size]
        self.raw=RawCover(rows,needed,record_model=Records(rows) if raw_model=='record' else None)
        require(self.raw.root.digest==last.state.raw,'different raw input at the publisher')
        self.preludes={}
        labels={}
        for mask in range(1<<len(menu)):
            extra=tuple(e for i,e in enumerate(menu) if mask>>i&1 and e not in mandatory)
            if extra not in labels:
                ids=sorted({*mandatory,*extra})
                issued=data.catalogues['ordinary'].prove(ids)
                views=shared_issuance_cover.verify(source,ids,issued)
                pins=checked_requests('ordinary',questions,source,views)
                certified={s.size:s.raw for s in views.values()}
                certified[last.state.size]=last.state.raw
                bridges=shared_window_inputs.produce(data.tree,pins,certified,{})
                labels[extra]=wire.encode([extra,issued,bridges])
            self.preludes[mask]=labels[extra]
        licence=[24+len(self.preludes[mask]) for mask in range(1<<len(menu))]
        optimum=optimize([q[2] for q in self.qs],[q[0] for q in self.qs],programs,prices,licence,self.raw.cost)
        self.cost,self.h,self.mask,chosen,self.curve=optimum
        self.choices=[menu[i] if i is not None else None for i in chosen]

    def message(self,*,joint_keys=False,earliest=False):
        h,mask,chosen=self.h,self.mask,self.choices
        if earliest:
            h=0
            chosen=[next(e for e in self.menu if self.data.views['ordinary'][e].size>=q[2]) for q in self.qs]
            mask=sum(1<<i for i,e in enumerate(self.menu) if e in chosen)
        message=bytearray(b'PBmulti2' if joint_keys else b'PBmulti1')
        message.extend(pack('>Q',h)+frame(self.preludes[mask])+frame(self.raw.encode(h)))
        assignments=[(e,q) for e,q in zip(chosen,self.qs,strict=True) if e is not None]
        for e,_ in assignments:
            message.extend(e.to_bytes(self.width,'big'))
        if joint_keys:
            groups=defaultdict(list)
            for e,q in assignments:
                groups[e].append(q)
            for e,qs in sorted(groups.items()):
                directory,program,_=fields(self.data,e,qs)
                message.extend(frame(directory)+frame(program))
        else:
            for e,k in sorted({(e,q[0]) for e,q in assignments}):
                message.extend(frame(self.directories[e,k]))
            for e,q in assignments:
                message.extend(frame(self.packets[e,q]))
            if not earliest:
                require(len(message)==self.cost,'different planned and serialized multi-view prices')
        return bytes(message)


def read(source,trust,mapper,questions,packet):
    p,last,_,_=source
    require(trust.parts[2]==2 and p.scope==trust.rules().scope,'different original BI authority')
    r=Reader(packet)
    tag=r.take(8)
    require(tag in (b'PBmulti1',b'PBmulti2'),'unknown multi-view packet')
    h=r.number(8)
    extra,issued,bridges=wire.decode(r.take(r.number(4)))
    require(type(extra) is list and extra==sorted(set(extra)) and all(type(e) is int and 0<e<=last.index for e in extra),
            'invalid address for historical native view')
    ids=sorted({q[0] for q in questions}.union(extra))
    views=shared_issuance_cover.verify(source,ids,issued)
    pins=checked_requests('ordinary',questions,source,views)
    certified={v.size:v.raw for v in views.values()}
    certified[last.state.size]=last.state.raw
    shared_window_inputs.verify(pins,certified,{},bridges)
    rows=read_cover(last.state.size,h,last.state.raw,r.take(r.number(4)))
    qs=distinct(questions)
    answers=replay_answers(trust,mapper,rows,h,[q for q in qs if q[2]<=h])
    width=max(1,(last.index.bit_length()+7)//8)
    assigned=[(r.number(width),q) for q in qs if q[2]>h]
    require(all(e in views and q[2]<=views[e].size for e,q in assigned),'ineligible original native checkpoint')
    def consume(e,sub,directory,body):
        view=views[e]
        requests=at_view(view,e,sub)
        anchors,names=native.requests_at(requests,{e:view},view)
        found,_=native.read_program(view,requests,anchors,names,directory,body,supplied_rows=rows)
        answers.update(zip(sub,found,strict=True))
    if tag==b'PBmulti1':
        paths={key:r.take(r.number(4)) for key in sorted({(e,q[0]) for e,q in assigned})}
        for e,q in assigned:
            consume(e,[q],paths[e,q[0]],r.take(r.number(4)))
    else:
        groups=defaultdict(list)
        for e,q in assigned:
            groups[e].append(q)
        for e,sub in sorted(groups.items()):
            consume(e,sub,r.take(r.number(4)),r.take(r.number(4)))
    r.done()
    return tuple(answers[q[3],q[4],q[5],q[6]] if q[4]<q[5] else () for q in questions)
