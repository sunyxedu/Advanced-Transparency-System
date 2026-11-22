"""Mixed historical sessions with native key bands and original frame disclosures under one source receipt."""

from bisect import bisect_right
from collections import defaultdict
from itertools import combinations
from struct import pack

import cbor2

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import manifest_cover_plan as cover
from manifest_window_control import _routes, _table
from monotone_graph import Reader
import ordered_manifest_suffix as suffix
import ordinal_manifest_rows as ordinals
from packed_digit_runs import require
import selective_manifest_frame as frame
import shared_issuance_cover as catalogue
import shared_window_inputs as raw
from shared_window_service import Coverage, checked_requests, merged, native_read, release
from vindex_history import uint


def _refs(v, by_value, restore=False):
    if isinstance(v,cbor2.CBORTag):
        require(restore and v.tag==60007 and type(v.value) is int and v.value in by_value,
                "unknown shared original body reference")
        return by_value[v.value]
    if type(v) in (tuple,list):
        return [_refs(x,by_value,restore) for x in v]
    if not restore and type(v) is bytes and v in by_value and len(v)>8:
        return cbor2.CBORTag(60007,by_value[v])
    return v


def _option(role, key, epoch, data):
    require(len(data)<1<<32,"oversized native proof option")
    return pack(">BIII",role,key,epoch,len(data))+data


def _one(data):
    return pack(">I",len(data))+data


class Menu:
    """Prepay one raw body table and issuance set; price all alternatives in the same record encoding."""
    def __init__(self, kind, source, prover, manifests, requests):
        self.kind,self.source,self.prover=kind,source,prover
        self.requests=requests
        self.names=sorted({q[3] for q in requests})
        self.routes=_routes(requests)
        self.ids={name:i for i,name in enumerate(self.names)}
        boundaries={key:i for i,key in enumerate(self.routes)}
        all_ids=list(range(source[1].index+1))
        proof=prover.catalogue.prove(all_ids)
        views,clocks=catalogue.verify_with_clocks(source,all_ids,proof)
        self.views,self.clocks=views,clocks
        self.manifests=manifests
        pins=checked_requests(kind,requests,source,views)
        available={size:h for size,h,_ in (release(kind,v) for v in views.values())}
        demands=defaultdict(list)
        hits=set()
        for _,_,_,key,lo,hi,last,_ in requests:
            chosen=prover.hits(key,lo,hi,last)
            hits.update(chosen)
            if lo<hi:
                demands[key].append((chosen[0] if chosen and last else lo,hi))
        self.payloads={p:prover.records[p] for p in sorted(hits)}
        self.by_value={v:p for p,v in self.payloads.items()}
        self.context=[b"SWmixed1",proof,[[p,v] for p,v in self.payloads.items()],
                      raw.produce(prover.tree,pins,available,self.payloads)]
        ends=[release(kind,views[i])[0] for i in all_ids]
        self.cells={}
        for key, spans in demands.items():
            for lo,hi in merged(spans):
                e=bisect_right(ends,lo)
                while e<len(ends) and ends[e-1]<hi:
                    name=(self.ids[key],e)
                    a,b=max(lo,ends[e-1]),min(hi,ends[e])
                    if name in self.cells:
                        a0,b0=self.cells[name]
                        a,b=min(a,a0),max(b,b0)
                    self.cells[name]=a,b
                    e+=1
        positions={}
        for e,m in enumerate(manifests,1):
            for k,_ in m.rows:
                positions[e,k]=[]
        for key in demands:
            k=route(key)
            for p in prover.positions[key]:
                positions[bisect_right(ends,p),k].append(p)
        self.group_positions=positions
        self.relevant={}
        self.columns={}
        for e in sorted({e for _,e in self.cells}):
            m=manifests[e-1]
            relevant=set()
            for k,ref in m.rows:
                i=boundaries.get(k)
                if (i,e) in self.cells:
                    a,b=self.cells[i,e]
                    if a<=ref.last and ref.first<b:
                        relevant.add((e,k))
            self.relevant[e]=relevant
            extra={p:TreeHash.leaf(prover.records[p]) for g in sorted(relevant)
                   for p in positions[g] if p not in self.payloads}
            packet=frame.encode(source,views,clocks,e,m,self.routes,self.payloads,extra=extra,
                                positions=positions,required=relevant)
            body=caps.encode([[[p,h] for p,h in sorted(extra.items())],packet])
            self.columns[e]=_option(1,0,e,body)
        self.key_cells=defaultdict(list)
        for k,e in sorted(self.cells):
            self.key_cells[k].append(e)
        self.cache={}
        self.local={(k,e):_option(2,k,e,self.band(k,*limits)) for (k,e),limits in self.cells.items()}
        self.rows={k:_option(0,k,0,self.row(k,items)) for k,items in self.key_cells.items()}

    def band(self,k,lo,hi):
        key=(k,lo,hi)
        if key not in self.cache:
            name=self.names[k]
            matches=self.prover.hits(name,lo,hi,False)
            modes=(False,True) if not matches or matches==[lo] else (False,)
            choices=[]
            for i,view in self.views.items():
                if release(self.kind,view)[0]>=hi:
                    for last in modes:
                        band=self.prover.band(i,name,lo,hi,last)
                        choices.append(_one(caps.encode(_refs(band,self.by_value))))
            self.cache[key]=min(choices,key=len)
        return self.cache[key]

    def row(self,k,uncovered):
        """Minimum additive band lengths; an outward extension may be cheaper than its subinterval."""
        if not uncovered:
            return b""
        units=self.key_cells[k]
        options=[]
        for a,start in enumerate(units):
            for stop in units[a:]:
                body=self.band(k,self.cells[k,start][0],self.cells[k,stop][1])
                options.append((start,stop,body))
        _, chosen=cover.intervals(uncovered,[(a,b,len(body)) for a,b,body in options])
        return b"".join(options[i][2] for i in chosen)

    def packet(self, options):
        return [*self.context,b"".join(options)]

    def mincut(self):
        costs=lambda pool:{k:len(v) for k,v in pool.items()}
        p=cover.solve(costs(self.rows),costs(self.columns),costs(self.local))
        chosen=([self.rows[k] for k in sorted(p.rows)]+[self.columns[e] for e in sorted(p.frames)]
                +[self.local[g] for g in sorted(p.cells)])
        require(sum(map(len,chosen))==p.price,"mixed source optimization mismatch")
        return p,self.packet(chosen)

    def bands(self, selected):
        chosen=[self.columns[e] for e in sorted(selected)]
        for k,items in self.key_cells.items():
            remaining=[e for e in items if e not in selected]
            if remaining:
                chosen.append(_option(0,k,0,self.row(k,remaining)))
        return self.packet(chosen)

    def exact(self):
        epochs=sorted(self.columns)
        choices=(self.bands(set(v)) for n in range(len(epochs)+1) for v in combinations(epochs,n))
        return min(choices,key=lambda p:len(p[-1]))

    def _uncovered(self, selected):
        native,support=[],set()
        for k,epochs in self.key_cells.items():
            others=[e for e in epochs if (k,e) not in selected]
            if others:
                body=self.row(k,others)
                native.append(_option(0,k,0,body))
                r=Reader(body)
                while r.at<len(body):
                    support.add(caps.decode(r.take(r.number(4)))[0])
        return native,support

    def _context(self, support, sparse):
        if not sparse:
            return self.context,self.views
        public={0,self.source[1].index}|{q[0] for q in self.requests}
        ids=sorted(public|support)
        views={i:self.views[i] for i in ids}
        certified={n:h for n,h,_ in (release(self.kind,v) for v in views.values())}
        pins=checked_requests(self.kind,self.requests,self.source,views)
        attestation=[sorted(support-public),self.prover.catalogue.prove(ids)]
        return [b"SWmixed2",attestation,self.context[2],raw.produce(self.prover.tree,pins,certified,self.payloads)],views

    def ordinal(self, cells, *, sparse=False):
        """Prove selected lexical cells in one ordinal forest. Authenticate other cells with native key bands."""
        selected=set(cells)
        native,support=self._uncovered(selected)
        context,views=self._context(support|{e for _,e in selected},sparse)
        options=[]
        if selected:
            extra,proof=ordinals.encode(self,selected,views)
            options.append(_option(4,0,0,caps.encode([sorted(extra.items()),proof])))
        return [*context,b"".join(options+native)]

    def source_suffixes(self, lengths, *, sparse=True):
        """Authenticate the chosen trailing groups, retaining only necessary historical cutoffs."""
        by_route={route(name):name for name in self.prover.positions}
        chosen=set()
        catalogs={}
        for e,r in lengths.items():
            require(e in self.columns,"irrelevant source frame")
            m=self.manifests[e-1]
            labels=[by_route[k] for k,_ in m.rows]
            require(0<r<=len(labels),"wrong original source suffix extent")
            catalogs[e]=suffix.Archive(self.source,self.views,e,m,labels)
            chosen.update((k,t) for k,t in self.cells if t==e and (r==len(labels) or self.names[k]>=labels[-r]))
        native,support=self._uncovered(chosen)
        context,views=self._context(support|set(lengths),sparse)
        proofs=[]
        for e in sorted(lengths):
            obj,r=catalogs[e],lengths[e]
            needed=self.relevant[e]&{(e,k) for k,_ in obj.m.rows[-r:]}
            extra={p:TreeHash.leaf(self.prover.records[p]) for g in sorted(needed)
                   for p in self.group_positions[g] if p not in self.payloads}
            proof=obj.prove(r,self.names,self.payloads,extra=extra,positions=self.group_positions,required=needed,
                            single_cut=e-1 not in views)
            proofs.append(_option(3,0,e,caps.encode([sorted(extra.items()),proof])))
        return [*context,b"".join(proofs+native)]

    def nested(self):
        """Choose nested temporal native bands and authenticated suffixes of source-key order."""
        require(self.kind=="grouped","ordered source suffixes require the grouped receipt")
        names_by_route={route(name):name for name in self.prover.positions}
        row_options={k:[b"",*[_option(0,k,0,self.row(k,items[-j:])) for j in range(1,len(items)+1)]]
                     for k,items in self.key_cells.items()}
        options,req_level={},{}
        for e in self.columns:
            m=self.manifests[e-1]
            ordered=[names_by_route[k] for k,_ in m.rows]
            n=len(ordered)
            if not n:
                # A full frame carries zero source rows; its proven span and
                # empty original count still give a legal complete disclosure.
                options[e]=[b"",self.columns[e]]
                req_level.update({(k,t):1 for k,t in self.cells if t==e})
                continue
            archive=suffix.Archive(self.source,self.views,e,m,ordered)
            choices=[b""]
            for j in range(1,n):
                routed={k for k,_ in m.rows[-j:]}
                needed={g for g in self.relevant[e] if g[1] in routed}
                extra={p:TreeHash.leaf(self.prover.records[p]) for g in sorted(needed)
                       for p in self.group_positions[g] if p not in self.payloads}
                proof=archive.prove(j,self.names,self.payloads,extra=extra,positions=self.group_positions,required=needed)
                body=caps.encode([[[p,h] for p,h in sorted(extra.items())],proof])
                choices.append(_option(3,0,e,body))
            choices.append(self.columns[e])
            options[e]=choices
            for k,t in self.cells:
                if t==e:
                    before=bisect_right(ordered,self.names[k])-1
                    req_level[k,e]=n-max(0,before)
        cells={(k,e):(len(self.key_cells[k])-self.key_cells[k].index(e),req_level[k,e],len(self.local[k,e]))
               for k,e in self.cells}
        plan=cover.nested({k:list(map(len,v)) for k,v in row_options.items()},
                          {e:list(map(len,v)) for e,v in options.items()},cells)
        chosen=[row_options[k][j] for k,j in sorted(plan.rows.items()) if j]
        chosen.extend(options[e][j] for e,j in sorted(plan.frames.items()) if j)
        chosen.extend(self.local[g] for g in sorted(plan.cells))
        require(sum(map(len,chosen))==plan.price,"nested mixed proof charge differs")
        return plan,self.packet(chosen)


def verify(kind, source, requests, packet, *, ordered_scope=None):
    require(type(packet) is list and len(packet)==5 and packet[0] in (b"SWmixed1",b"SWmixed2"), "wrong mixed source format")
    tag,issuance,bodies,bridge,data=packet
    if tag==b"SWmixed1":
        ids=range(source[1].index+1)
    else:
        require(type(issuance) is list and len(issuance)==2 and type(issuance[0]) is list,"invalid sparse issuance list")
        extra,issuance=issuance
        public={0,source[1].index}|{q[0] for q in requests}
        require(all(uint(i) and i<=source[1].index and i not in public for i in extra)
                and all(a<b for a,b in zip(extra,extra[1:])),"invalid additional issuance indices")
        ids=sorted(public|set(extra))
    views,clocks=catalogue.verify_with_clocks(source,ids,issuance)
    pins=checked_requests(kind,requests,source,views)
    certified={n:h for n,h,_ in (release(kind,v) for v in views.values())}
    payloads=_table(bodies)
    raw.verify(pins,certified,payloads,bridge)
    names=sorted({q[3] for q in requests})
    routes=_routes(requests)
    observed=defaultdict(list)
    r=Reader(data)
    used=set()
    while r.at<len(r.data):
        role,k,e=r.number(1),r.number(4),r.number(4)
        body=r.take(r.number(4))
        ident=(role,k,e)
        require(ident not in used,"duplicate hybrid object")
        used.add(ident)
        if role in (1,3,4):
            require(k==0 and (e==0 if role==4 else e in views and e>0),"invalid disclosed source frame")
            pair=caps.decode(body)
            require(type(pair) is list and len(pair)==2,"invalid column body")
            extra=_table(pair[0],True)
            if role==1:
                out=frame.verify(source,views,clocks,e,pair[1],routes,payloads,extra=extra)
                segments=[(out,lambda _: True)]
            elif role==3:
                result=suffix.verify(source,views,e,pair[1],names,payloads,extra=extra,ordered_scope=ordered_scope)
                segments=[(result.frame,result.excludes)]
            else:
                opened=ordinals.read(source,views,names,payloads,extra,pair[1],ordered_scope)
                segments=[(s.opened,s.excludes) for s in opened.values()]
            for out,excludes in segments:
                refs=dict(out.rows)
                for name,key in zip(names,routes,strict=True):
                    if key not in refs:
                        if excludes(name):
                            observed[name].append((out.lo,out.hi,()))
                    elif (out.index,key) in out.expanded:
                        positions=out.expanded[out.index,key]
                        values=[]
                        for p in positions:
                            h=TreeHash.leaf(payloads[p]) if p in payloads else extra.get(p)
                            if h is None:
                                # A singleton can expose its position while retaining just the opaque group digest.
                                break
                            values.append((p,h))
                        if len(values)==len(positions):
                            observed[name].append((out.lo,out.hi,values))
                        else:
                            observed[name].extend(((out.lo,refs[key].first,()),(refs[key].last+1,out.hi,())))
                    else:
                        observed[name].extend(((out.lo,refs[key].first,()),(refs[key].last+1,out.hi,())))
        else:
            require(role in (0,2) and k<len(names) and (role==0 and e==0 or role==2 and 0<e<=source[1].index),
                    "invalid native row or local object")
            key=names[k]
            bands=Reader(body)
            while bands.at<len(bands.data):
                item=_refs(caps.decode(bands.take(bands.number(4))),payloads,True)
                require(type(item) is list and len(item)==5,"invalid native mixed band")
                i,lo,hi,latest,proof=item
                require(type(i) is int and i in views,"unknown native mixed cover")
                size,h,aux=release(kind,views[i])
                require(type(lo) is int and type(hi) is int and 0<=lo<hi<=size and type(latest) is bool,
                        "incorrect mixed native range")
                result=native_read(kind,source,views,i,[i,size,h,key,lo,hi,latest,aux],proof)
                require(not latest or len(result)<=1,"incorrect latest result")
                start=result[0][0] if latest and result else lo
                observed[key].append((start,hi,[(p,TreeHash.leaf(v)) for p,v in result]))
    coverage={k:Coverage(observed[k]) for k in names}
    output, delivered=[],set()
    for _,_,_,k,lo,hi,latest,_ in requests:
        found=coverage[k].answer(lo,hi,latest)
        require(all(p in payloads and TreeHash.leaf(payloads[p])==h for p,h in found),
                "mixed proof does not authenticate the supplied original body")
        output.append(tuple((p,payloads[p]) for p,_ in found))
        delivered.update(p for p,_ in found)
    require(delivered==set(payloads),"unused bodies in mixed source proof")
    return output
