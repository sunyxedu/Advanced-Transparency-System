"""Shared completeness certificates for many historic windows under one authenticated original source."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import group_boundary_log as groups
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as registered
import shared_issuance_cover as catalogue
import shared_window_inputs as raw
from shared_window_outputs import compile_windows
from vindex_history import digest, uint


def release(kind, view):
    if kind == "ordinary":
        return view.size,view.raw,view.mapping
    require(kind == "grouped", "unknown native key directory")
    return view.cut.size,view.cut.raw,view.root


def original_source(kind, trust, image, host, sumdb, context):
    parts = caps.decode(context)
    require(type(parts) is list and len(parts)==2 and type(parts[0]) is bytes, "invalid signed source context")
    with TemporaryDirectory() as temp:
        path = Path(temp) / "source.receipt"
        path.write_bytes(parts[0])
        if kind == "ordinary":
            return binary.verify_source(trust,image,[path],host,parts[1],sumdb)
        require(kind=="grouped","unknown source receipt")
        return registered.verify_source(trust,image,[path],host,parts[1],sumdb,grouped=True,joint_births=True)


def pack_questions(requests):
    keys = sorted({r[3] for r in requests}); key_id = {k:i for i,k in enumerate(keys)}
    pins = sorted({(r[1],r[2]) for r in requests}); pin_id = {p:i for i,p in enumerate(pins)}
    issued = sorted({(r[0],r[7]) for r in requests}); ids = {v:i for i,v in enumerate(issued)}
    return [keys,pins,issued,[[ids[i,aux],pin_id[n,h],key_id[k],lo,hi,int(last)] for i,n,h,k,lo,hi,last,aux in requests]]


def read_questions(packet):
    require(type(packet) is list and len(packet)==4 and all(type(s) is list for s in packet),"bad query tables")
    keys,pins,issued,fields = packet
    require(all(type(k) is bytes for k in keys) and keys==sorted(set(keys)),"invalid shared keys")
    for table in (pins,issued):
        require(all(type(q) is list and len(q)==2 and uint(q[0]) and digest(q[1]) for q in table)
                and all(a[0]<b[0] for a,b in zip(table,table[1:])), "inconsistent native root table")
    result = []
    for q in fields:
        require(type(q) is list and len(q)==6 and all(map(uint,q)), "wrong query field")
        j,p,k,lo,hi,last = q
        require(j<len(issued) and p<len(pins) and k<len(keys) and lo<=hi<=pins[p][0] and last<2,"wrong shared window selector")
        result.append([issued[j][0],pins[p][0],pins[p][1],keys[k],lo,hi,bool(last),issued[j][1]])
    return result


def checked_requests(kind, requests, source, views):
    pins = {}
    for req in requests:
        require(type(req) in (list,tuple) and len(req)==8, "invalid original raw request")
        i,n,h,k,lo,hi,last,root = req
        require(uint(i) and i in views and uint(n) and uint(lo) and uint(hi) and lo<=hi<=n
                and type(k) is bytes and type(last) is bool and digest(h), "bad original window or raw pin")
        size,_,aux = release(kind,views[i])
        require(n<=size and root==aux and pins.setdefault(n,h)==h, "different requested raw or auxiliary checkpoint")
    return pins


def native_read(kind, source, views, i, request, body):
    packet = caps.encode(body)
    if kind == "ordinary":
        return binary.read_best(source,i,views[i],request,packet)
    tip = views[source[1].index]
    return groups.read(source,(tip.row_root,tip.birth_root),views[i],request,packet)


def merged(spans):
    result = []
    for start,end in sorted(spans):
        if start == end:
            continue
        if result and result[-1][1]>=start:
            result[-1] = (result[-1][0],max(result[-1][1],end))
        else:
            result.append((start,end))
    return result


class Coverage:
    def __init__(self, observations):
        values = {}
        for _lo,_hi,hits in observations:
            for p,value in hits:
                require(values.setdefault(p,value)==value, "conflicting certified raw values")
        self.positions = sorted(values)
        self.values = values
        self.spans = merged((lo,hi) for lo,hi,_ in observations)
        self.starts = [lo for lo,_ in self.spans]
        for lo,hi,hits in observations:
            a,b = bisect_left(self.positions,lo),bisect_left(self.positions,hi)
            require(self.positions[a:b] == [p for p,_ in hits], "conflicting completeness assertions")

    def bounds(self, lo, hi, latest):
        if lo == hi:
            return 0,0
        a,b = bisect_left(self.positions,lo),bisect_left(self.positions,hi)
        start = self.positions[b-1] if latest and a<b else lo
        j = bisect_right(self.starts,start)-1
        require(j>=0 and self.spans[j][1]>=hi, "the supplied evidence does not cover this original query")
        return (b-1,b) if latest and a<b else (a,b)

    def answer(self, lo, hi, latest):
        a,b = self.bounds(lo,hi,latest)
        return tuple((p,self.values[p]) for p in self.positions[a:b])


def verify(kind, source, requests, packet, *, project=None, factor_answers=False):
    require(type(packet) is list and packet, "missing shared historical session")
    tag = packet[0]
    keys = sorted({q[3] for q in requests})
    needed = {q[0] for q in requests}
    needed.add(source[1].index)
    if tag == b"SWraw001":
        require(project is not None and len(packet)==4 and uint(packet[2]) and packet[2]<=source[1].index
                and type(packet[3]) is list, "invalid full-replay request or missing approved source mapper")
        target, records = packet[2:]
        needed.update(range(target+1))
        views = catalogue.verify(source,sorted(needed),packet[1])
        pins = checked_requests(kind,requests,source,views)
        require(len(records) == release(kind,views[target])[0] and max(pins,default=0) <= len(records),
                "raw replay does not reach every supplied pin")
        image = Directory(TreeHash, True)
        positions = {k:[] for k in keys}
        for i in range(1,target+1):
            stop,expected,_ = release(kind,views[i])
            before = image.count
            region = records[before:stop]
            require(stop>before and all(type(v) is bytes for v in region), "incorrect original replay extent")
            labels = project(region)
            require(len(labels)==len(region),"incomplete approved source projection")
            for p,(v,names) in enumerate(zip(region,labels,strict=True),before):
                image.append_leaf(TreeHash.leaf(v))
                for k in set(names):
                    if k in positions:
                        positions[k].append(p)
            require(image.root()==expected,"raw replay disagrees with original published source")
        require(all(image.at(p).root == h for p,h in pins.items()),"different independent original raw pin")
        if factor_answers:
            covers = {k:Coverage([(0,len(records),[(p,records[p]) for p in ps])]) for k,ps in positions.items()}
            return compile_windows(covers,requests)
        answers = []
        for _,_,_,key,lo,hi,latest,_ in requests:
            values = positions[key]
            a,b = bisect_left(values,lo),bisect_left(values,hi)
            chosen = values[b-1:b] if latest and a<b else values[a:b]
            answers.append(tuple((p,records[p]) for p in chosen))
        return answers
    if tag == b"SWind001":
        require(len(packet)==3 and type(packet[2]) is list and len(packet[2])==len(requests),
                "incorrect independent opening count")
        views = catalogue.verify(source,sorted(needed),packet[1])
        checked_requests(kind,requests,source,views)
        if factor_answers:
            observed = defaultdict(list)
            for q,v in zip(requests,packet[2],strict=True):
                hits = native_read(kind,source,views,q[0],q,v)
                low = hits[-1][0] if q[6] and hits else q[4]
                observed[q[3]].append((low,q[5],hits))
            return compile_windows({k:Coverage(s) for k,s in observed.items()},requests)
        return [native_read(kind,source,views,q[0],q,v) for q,v in zip(requests,packet[2],strict=True)]
    require(tag in (b"SWband01",b"SWband02") and len(packet)==(5 if tag==b"SWband02" else 4)
            and type(packet[3]) is list and len(packet[3])==len(keys),
            "different batched key layout")
    if tag == b"SWband02":
        require(type(packet[4]) is list and all(uint(i) for i in packet[4])
                and packet[4]==sorted(set(packet[4])), "unexpected optional native views")
        needed.update(packet[4])
    for by_key in packet[3]:
        require(type(by_key) is list,"incorrect key bands")
        for item in by_key:
            require(type(item) is list and len(item)==5 and uint(item[0]), "unidentified verified window")
            needed.add(item[0])
    views = catalogue.verify(source,sorted(needed),packet[1])
    pins = checked_requests(kind,requests,source,views)
    certified = {0:TreeHash.empty}
    for state in views.values():
        n,h,_ = release(kind,state)
        require(certified.setdefault(n,h)==h, "conflicting issued source sizes")
    available, payloads = {},{}
    for key, bands in zip(keys,packet[3],strict=True):
        observed = []
        for i,lo,hi,latest,body in bands:
            size,h,aux = release(kind,views[i])
            require(uint(lo) and uint(hi) and lo<hi<=size and type(latest) is bool,
                    "invalid certified band extent")
            q = [i,size,h,key,lo,hi,latest,aux]
            results = native_read(kind,source,views,i,q,body)
            require(not latest or len(results)<=1, "invalid native latest response")
            bound = results[0][0] if latest and results else lo
            observed.append((bound,hi,results))
            for p,v in results:
                require(payloads.setdefault(p,v)==v,"different source bytes at one original position")
        available[key] = Coverage(observed)
    answers = compile_windows(available,requests) if factor_answers else [
        available[q[3]].answer(q[4],q[5],q[6]) for q in requests]
    if tag == b"SWband02":
        payloads=answers.payloads if factor_answers else {p:v for answer in answers for p,v in answer}
    raw.verify(pins,certified,payloads,packet[2])
    return answers


class Prover:
    def __init__(self, kind, source, archive, views, issuance_catalogue, tree, records, names):
        self.kind,self.source,self.archive = kind,source,archive
        self.views,self.catalogue,self.tree = views,issuance_catalogue,tree
        self.records = records
        self.positions = defaultdict(list)
        for i,keys in enumerate(names):
            for key in set(keys):
                self.positions[key].append(i)
        self.cached = {}

    def band(self,i,key,lo,hi,latest):
        name = i,key,lo,hi,latest
        if name not in self.cached:
            size,_,_ = release(self.kind,self.views[i])
            if self.kind == "ordinary":
                wire = self.archive.best(i,size,key,lo,hi,latest)
            else:
                wire = groups.query(self.archive,i,size,key,lo,hi,latest)
            self.cached[name] = [i,lo,hi,latest,caps.decode(wire)]
        return self.cached[name]

    def hits(self,k,lo,hi,latest):
        rows = self.positions[k]
        a,b = bisect_left(rows,lo),bisect_left(rows,hi)
        return rows[b-1:b] if latest and a<b else rows[a:b]

    def individual(self, requests, bodies):
        ids = sorted({q[0] for q in requests} | {self.source[1].index})
        return [b"SWind001",self.catalogue.prove(ids),bodies]

    def replay(self, requests):
        n = max((q[1] for q in requests),default=0)
        i = next(i for i,v in enumerate(self.views) if release(self.kind,v)[0] >= n)
        ids = sorted({q[0] for q in requests} | {self.source[1].index} | set(range(i+1)))
        return [b"SWraw001",self.catalogue.prove(ids),i,list(self.records[:release(self.kind,self.views[i])[0]])]

    def produce(self, requests, selections):
        keys = sorted({q[3] for q in requests})
        ids = {self.source[1].index} | {q[0] for q in requests}
        payloads = {}
        bands = []
        for key in keys:
            items = selections.get(key,[])
            bands.append(items)
            for i,lo,hi,latest,_ in items:
                ids.add(i)
                for p in self.hits(key,lo,hi,latest):
                    payloads[p] = self.records[p]
        views = {i:self.views[i] for i in ids}
        certified = {0:TreeHash.empty}
        for v in views.values():
            size,h,_ = release(self.kind,v)
            certified[size] = h
        pins = checked_requests(self.kind,requests,self.source,views)
        return [b"SWband01",self.catalogue.prove(sorted(ids)),raw.produce(self.tree,pins,certified,payloads),bands]
