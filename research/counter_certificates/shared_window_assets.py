"""A reversible fixed-price object table for globally coupled window-proof choices."""

from collections import Counter
from io import BytesIO
from itertools import combinations
from struct import pack

import cbor2
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
from shared_window_closure import Option, exact
import shared_window_inputs as raw
from shared_window_plan import cells
from shared_window_service import checked_requests, merged, release


def visit_bytes(v, collect):
    if type(v) is list:
        return [visit_bytes(child,collect) for child in v]
    return collect(v) if type(v) is bytes else v


def add_options(prover, requests, plans):
    by_key = {}
    for q in requests:
        by_key.setdefault(q[3],set()).add((q[4],q[5],q[6]))
    menus=[]
    for k,jobs in sorted(by_key.items()):
        options = [plan.get(k,[]) for plan in plans.values()]
        demand = merged(cells(prover,k,jobs))
        if demand:
            lo,hi = demand[0][0],demand[-1][1]
            for i,v in enumerate(prover.views):
                size = release(prover.kind,v)[0]
                if size>=hi:
                    options.append([prover.band(i,k,0,size,False)])
                    options.append([prover.band(i,k,lo,hi,False)])
                    options.append([prover.band(i,k,a,b,False) for a,b in demand])
        distinct = {}
        for q in options:
            distinct.setdefault(caps.encode(q),q)
        menus.append(list(distinct.values()))
    return menus


def object_options(menus):
    frequency = Counter()
    for candidates in menus:
        maximum = Counter()
        for candidate in candidates:
            counts=Counter()
            def collect(v):
                if len(v)>=12:
                    counts[v]+=1
                return v
            visit_bytes(candidate,collect)
            maximum |= counts
        frequency.update(maximum)
    eligible = sorted((v for v,count in frequency.items() if count>1),key=lambda v:(-frequency[v],v))
    id_of = {v:i for i,v in enumerate(eligible)}
    chosen, wires, covers = [],[],[]
    for menu in menus:
        options, encoded, views = [],[],[]
        for j,bands in enumerate(menu):
            need=set()
            def mark(v):
                idx=id_of.get(v)
                if idx is None:
                    return v
                need.add(idx)
                return cbor2.CBORTag(60002,idx)
            wire=caps.encode(visit_bytes(bands,mark))
            encoded.append(wire)
            options.append(Option(4+len(wire),frozenset(need),j))
            views.append(frozenset(b[0] for b in bands))
        chosen.append(options)
        wires.append(encoded)
        covers.append(views)
    return eligible,chosen,wires,covers


def field(x):
    return pack(">I",len(x))+x


def choose(prover, requests, plans):
    menus=add_options(prover,requests,plans)
    objects, options, wires, covers = object_options(menus)
    prices={i:8+len(v) for i,v in enumerate(objects)}
    base = {prover.source[1].index} | {q[0] for q in requests}
    extra = sorted(set(range(1,len(prover.views)))-base)
    must = {p:prover.records[p] for q in requests for p in prover.hits(q[3],q[4],q[5],q[6])}
    best = None
    runs=branches=nodes=0
    for count in range(len(extra)+1):
        for additional in combinations(extra,count):
            allowed=base|set(additional)
            filtered = [[o for o in opts if covers[i][o.index]<=allowed] for i,opts in enumerate(options)]
            if not all(filtered):
                continue
            scoped={i:prover.views[i] for i in allowed}
            pins=checked_requests(prover.kind,requests,prover.source,scoped)
            certified={0:TreeHash.empty}
            for view in scoped.values():
                n,h,_=release(prover.kind,view)
                certified[n]=h
            header=(b"SWpool01"+field(caps.encode(sorted(allowed)))+field(prover.catalogue.prove(sorted(allowed)))
                    +field(caps.encode(raw.produce(prover.tree,pins,certified,must))))
            minimum,selection,audit=exact(filtered,prices)
            total=len(header)+4+minimum
            runs+=1
            branches+=audit["branches"]
            nodes+=audit["closures"]
            if best is None or total<best[0]:
                best=(total,header,selection,sorted(allowed),audit)
    require(best is not None,"no usable complete window plan")
    total,header,selection,ids,selected_audit = best
    used=set().union(*(options[i][j].objects for i,j in enumerate(selection)))
    buf=bytearray(header+pack(">I",len(used)))
    for i in sorted(used):
        buf.extend(pack(">I",i)+field(objects[i]))
    for i,j in enumerate(selection):
        buf.extend(field(wires[i][j]))
    require(len(buf)==total,"actual shared packet differs from its exact optimization objective")
    return bytes(buf),dict(menu_sizes=list(map(len,menus)),candidate_objects=len(objects),paid_objects=len(used),
                           actual_object_bytes=sum(prices[i] for i in used),minimum=len(buf),issuance_sets=runs,
                           closure_solves=nodes,branching_nodes=branches,selected_issuances=ids,
                           selected_options=selection,selected_optimization=selected_audit)


def decode(payload, key_count):
    source = BytesIO(payload)
    def take(n):
        data = source.read(n)
        require(len(data)==n,"truncated joint asset evidence")
        return data
    def number():
        return int.from_bytes(take(4),"big")
    def value():
        return take(number())
    require(take(8)==b"SWpool01","incorrect joint asset codec")
    indexes, issuer, pins = caps.decode(value()),value(),caps.decode(value())
    table,used = {},set()
    previous=-1
    count=number()
    require(count<=len(payload)//8,"impossible object count")
    for _ in range(count):
        i=number()
        require(i>previous,"unordered or duplicate shared native object")
        table[i]=value()
        previous=i
    def restore(v):
        if type(v) is list:
            return [restore(child) for child in v]
        if type(v) is cbor2.CBORTag:
            require(v.tag==60002 and type(v.value) is int and v.value in table,"invalid opaque native reference")
            used.add(v.value)
            return table[v.value]
        require(v is None or type(v) in (int,bool,bytes,str),"unknown native assertion")
        return v
    bands=[restore(caps.decode(value())) for _ in range(key_count)]
    require(not source.read(1) and used==table.keys(),"unused jointly priced fields")
    return [b"SWband02",issuer,pins,bands,indexes]
