"""Use a retained later point-vector source for complete historical windows and price its cover catalogue."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
import rank_envelope_batch as ranks
import shared_issuance_cover as native
from shared_window_service import release
import snapshot_window_service as source
from single_successor_index import check_multi,multiproof,read_key_batch
from single_successor_service import jobs


@dataclass(frozen=True,slots=True)
class Cover:
    epoch:int
    size:int
    raw:bytes
    chain:bytes
    count:int
    keys:int
    occurrences:bytes
    heads:bytes

    def leaf(self):
        return TreeHash.leaf(b'SCage001'+pack('>IQQQ',self.epoch,self.size,self.count,self.keys)
                             +self.raw+self.chain+self.occurrences+self.heads)


def retained(heads,mode):
    require(heads and all(v.epoch==i for i,v in enumerate(heads)),'incomplete source calendar')
    if mode=='all':return tuple(heads)
    if mode=='terminal':return (heads[-1],)
    require(mode=='dyadic','unknown historical covering plan')
    bands={}
    for view in heads:
        band=(view.count+1).bit_length()-1
        bands[band]=view
    return tuple(bands.values())


class Shelf:
    def __init__(self,covers):
        self.covers=covers;self.times=[x.epoch for x in covers]
        self.tree=Directory(TreeHash,True)
        for c in covers:self.tree.append_leaf(c.leaf())

    def select(self,requests):
        uses=defaultdict(list)
        for j,q in enumerate(requests):
            i=bisect_left(self.times,q[0])
            require(i<len(self.times),'no retained cover')
            uses[i].append(j)
        return dict(sorted(uses.items()))


def all_positions(requests,body,n,size):
    from compact_snapshot_hash import get_points
    require(len(body[1])==len(requests),'incomplete received routes')
    found=set()
    for coords,_ in body[1]:
        r=Reader(coords)
        if coords:found.update(get_points(r,n,size))
        r.done()
    return sorted(found)


def build(s,shelf,cache,q,kind,*,held=False):
    used=shelf.select(q)
    ids=sorted({len(s.views[kind])-1,*(r[0] for r in q),*(shelf.covers[i].epoch for i in used)})
    views={i:s.views[kind][i] for i in ids};end=s.views[kind][-1]
    size,digest,_=release(kind,end)
    norm,pins=source.parameters(kind,s.sources[kind],views,q,size,digest)
    link=bytearray();ranks._raw_packet(s.tree.at(size),ranks._params(size,pins),(),pins,link)
    entries=[];selected=[];bodies={};details=[]
    for i,scope in used.items():
        v=shelf.covers[i];reader=cache(v.epoch)
        query=jobs([norm[j] for j in scope])
        body=reader.key_batch(query,s.raw)
        pos=all_positions(query,body,v.count,v.size)
        for p,raw in zip(pos,body[2],strict=True):require(bodies.setdefault(p,raw)==raw,'conflicting original record')
        selected.append([body[0],body[1],body[3],body[4]])
        if not held:entries.append([i,v.epoch,v.count,v.keys,v.occurrences,v.heads])
        details.append((i,len(scope),len(body[3])//32+len(body[4])//32))
    return [b'SCaged01',entries,b'' if held else multiproof(shelf.tree,used),
            s.catalogues[kind].prove(ids),bytes(link),selected,[bodies[p] for p in sorted(bodies)]],details


def read(approved,kind,requests,wire,*,shelf=None,catalogue=None,count=None):
    tag,declared,outer,native_proof,link,batches,raw=wire
    require(tag==b'SCaged01','wrong aged point service')
    if shelf is not None:
        require(not declared and not outer,'redundant trusted-cover claims')
        uses=shelf.select(requests)
        covers={i:shelf.covers[i] for i in uses}
        descriptor={i:c.epoch for i,c in covers.items()}
    else:
        require(count is not None and type(declared) is list and all(type(v) is list and len(v)==6 for v in declared),'incomplete cover catalogue opening')
        order=[v[0] for v in declared]
        require(all(type(i) is int and 0<=i<count for i in order) and order==sorted(set(order)),'wrong cover ordinals')
        times=[v[1] for v in declared]
        require(all(type(i) is int and i>=0 for i in times) and times==sorted(set(times)),'nonmonotone original release')
        uses=defaultdict(list)
        for j,q in enumerate(requests):
            k=bisect_left(times,q[0]);require(k<len(times),'all supplied snapshots precede original release')
            uses[order[k]].append(j)
        require(sorted(uses)==order,'unused declared cover')
        descriptor=dict(zip(order,times,strict=True))
    last=approved[1]
    ids=sorted({last.index,*(r[0] for r in requests),*descriptor.values()})
    views,clocks=native.verify_with_clocks(approved,ids,native_proof)
    n,h,_=release(kind,views[last.index])
    qs,pins=source.parameters(kind,approved,views,requests,n,h)
    rp=Reader(link);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},rp);rp.done()
    if shelf is None:
        covers={}
        for i,e,f,d,a,b in declared:
            size,root,_=release(kind,views[e]);require(type(f) is int and type(d) is int and 0<=d<=f,'bad point counts')
            covers[i]=Cover(e,size,root,clocks[e],f,d,a,b)
        check_multi(count,catalogue,{i:c.leaf() for i,c in covers.items()},outer)
    else:
        for c in covers.values():
            size,root,_=release(kind,views[c.epoch])
            require((c.size,c.raw,c.chain)==(size,root,clocks[c.epoch]),'held cover belongs to a different native source')
    require(len(batches)==len(covers),'missing point batches')
    rows=[];points=set()
    for (i,c),parts in zip(covers.items(),batches,strict=True):
        query=jobs([qs[j] for j in uses[i]])
        t,b,op,tp=parts
        body=[t,b,[],op,tp];ps=all_positions(query,body,c.count,c.size)
        rows.append((i,query,ps,body));points.update(ps)
    ordered=sorted(points);require(len(raw)==len(ordered),'wrong cross-cover record pool')
    records=dict(zip(ordered,raw,strict=True))
    answer=[None]*len(qs);steps=[]
    for i,query,ps,body in rows:
        c=covers[i];body[2]=[records[p] for p in ps]
        got,cost=read_key_batch(c.count,c.keys,c.occurrences,c.heads,query,body,c.size)
        steps.append(cost)
        for j in uses[i]:
            k,lo,hi,last=qs[j]
            require(hi<=c.size and requests[j][0]<=c.epoch,'snapshot precedes the original request')
            answer[j]=got[k,lo,hi,last]
    return tuple(answer),steps
