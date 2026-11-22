"""Share each returned key interval once and recover certificate assignments from authenticated lifetimes."""

from bisect import bisect_left,bisect_right
from collections import defaultdict

from compact_snapshot_hash import get_points,put_points
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from single_successor_index import K0,key_step,ke
from validity_history import Gap,Event,verify_points
from vindex_history import digest,uint


class Active:
    """Fenwick prefix counts over certificate lower boundaries, with order-statistic selection."""
    def __init__(self,n):
        self.counts=[0]*(n+1)

    def change(self,i,delta):
        i+=1
        while i<len(self.counts):
            self.counts[i]+=delta;i+=i&-i

    def before(self,end):
        count=0
        while end:
            count+=self.counts[end];end-=end&-end
        return count

    def at(self,k):
        n=len(self.counts)-1
        i=0
        for level in reversed(range(n.bit_length())):
            j=i+(1<<level)
            if j<=n and self.counts[j]<k:
                i=j;k-=self.counts[j]
        return i


def assign(anchors,requests):
    # At equal times a closing certificate must leave before a replacement is installed.
    changes=[];bounds=[]
    for i,obj in enumerate(anchors):
        if isinstance(obj,Gap):
            lower=(-1 if obj.low is None else obj.low,1)
            start=obj.start
        else:
            lower=(obj.key,0)
            start=obj.pos+1
        require(not obj.until or start<obj.until,'unusable zero-length validity witness')
        changes.append((start,1,lower,i))
        if obj.until:changes.append((obj.until,-1,lower,i))
        bounds.append(lower)
    coords=sorted(set(bounds));where={v:i for i,v in enumerate(coords)}
    events=sorted(changes)
    active=Active(len(coords));nodes={}
    ordered=sorted((h,j,k) for j,(k,l,h,_) in enumerate(requests) if l<h)
    out=[None]*len(requests)
    at=0
    for h,j,k in ordered:
        while at<len(events) and events[at][0]<=h:
            _,action,lower,i=events[at];addr=where[lower]
            if action==1:
                require(addr not in nodes,'overlapping historical anchors')
                nodes[addr]=i
            else:
                require(nodes.pop(addr,None)==i,'invalid closing certificate')
            active.change(addr,action);at+=1
        rank=active.before(bisect_right(coords,(k,0)))
        require(rank>0,'no supplied lower boundary')
        i=nodes[active.at(rank)];obj=anchors[i]
        if isinstance(obj,Gap):
            require((obj.low is None or obj.low<k) and (obj.high is None or k<obj.high),'uncovered historical absence')
        else:
            require(obj.key==k,'incorrect event at requested key')
        out[j]=i
    return out


def build(index,requests,raw):
    requested=sorted({k for k,_,_,_ in requests})
    number={v:i for i,v in enumerate(requested)}
    ids=set();windows=defaultdict(list)
    for k,lo,hi,last in requests:
        if lo==hi:continue
        i,n=index.find(k,hi);ids.add(i)
        if n and index.posts[k][n-1]>=lo:
            a=n-1 if last else bisect_left(index.posts[k],lo,0,n)
            windows[k].append((a,n))
    chunks=[]
    included=set();values=set()
    for k,ranges in sorted(windows.items()):
        merged=[]
        for a,b in sorted(ranges):
            if merged and a<=merged[-1][1]:
                merged[-1]=(merged[-1][0],max(b,merged[-1][1]))
            else:merged.append((a,b))
        ps=index.posts[k]
        for a,b in merged:
            positions=ps[a:b]
            chunks.append([number[k],ps[a-1]+1 if a else 0,index.chains[k][a] if a else b'',put_points(positions)])
            included.update((k,p) for p in positions);values.update(positions)
    ranking=getattr(index,'rank',None)
    selected=sorted((i if ranking is None else ranking[i],i) for i in ids)
    objects=[];prev=0
    def bound(k):
        if k is None:return None
        return number[k] if k in number else ke(k)
    for i,logical in selected:
        obj=index.objects[logical]
        if isinstance(obj,Gap):
            objects.append([i-prev,0,bound(obj.low),bound(obj.high),obj.start,obj.until])
        else:
            hidden=b'' if (obj.key,obj.pos) in included else obj.state
            objects.append([i-prev,1,number[obj.key],obj.pos,obj.until,hidden])
        prev=i
    return [b'AVquery2',objects,chunks,index.tree.proof([i for i,_ in selected]),[raw[p] for p in sorted(values)]]


def read(count,root,uniform,requests,packet,source_size):
    require(type(packet) is list and len(packet)==5 and packet[0]==b'AVquery2','incorrect compact validity proof')
    _,objects,chunks,path,raw=packet
    require(type(objects) is list and type(chunks) is list and type(raw) is list and len(objects)<=len(requests)
            and len(chunks)<=len(requests),'unexpected validity work')
    require(all(uint(lo) and uint(hi) and lo<=hi<=source_size and type(last) is bool for _,lo,hi,last in requests),
            'out of bounds protected window')
    public=sorted({k for k,_,_,_ in requests})
    def named(v):
        require(uint(v) and v<len(public),'unknown public key reference')
        return public[v]
    def bound(v):
        if v is None:return None
        if type(v) is int:return named(v)
        require(digest(v),'invalid hidden route')
        return int.from_bytes(v,'big')
    segments=[];needed=set();previous=None
    for x in chunks:
        require(type(x) is list and len(x)==4,'invalid chain component')
        key,prior,seed,encoded=x;k=named(key)
        require(uint(prior) and (digest(seed) if prior else seed==b'') and type(encoded) is bytes,
                'invalid old predecessor')
        r=Reader(encoded);positions=tuple(get_points(r,len(raw),source_size));r.done()
        require(positions and prior<=positions[0] and (previous is None or previous<(k,positions[0])),
                'unordered or overlapping chain')
        previous=k,positions[-1]
        needed.update(positions)
        segments.append((k,prior,seed,positions))
    require(len(raw)==len(needed) and all(type(v) is bytes for v in raw),'invalid shared raw values')
    payload=dict(zip(sorted(needed),raw,strict=True))
    raw_hash={p:TreeHash.leaf(v) for p,v in payload.items()}
    recovered={};components={}
    for k,prior,seed,ps in segments:
        value=seed if prior else K0
        for p in ps:
            value=key_step(prior,value,p,raw_hash[p]);prior=p+1
            recovered[k,p]=value
        components[k,ps[-1]]=False
    anchors=[];points={};i=0
    for j,row in enumerate(objects):
        require(type(row) is list and len(row)==6 and uint(row[0]) and (j==0 or row[0]>0),'invalid validity row')
        i+=row[0];kind=row[1]
        if kind==0:
            _,_,lo,hi,start,until=row
            a,b=bound(lo),bound(hi)
            require(uint(start) and uint(until) and start<=source_size and (not until or until<=source_size)
                    and (a is None or b is None or a<b),'invalid original key gap bounds')
            obj=Gap(a,b,start,until)
        else:
            require(kind==1,'unknown lifetime row')
            _,_,key,p,until,supplied=row;k=named(key)
            require(uint(p) and p<source_size and uint(until) and (not until or until<=source_size),'invalid event position')
            if (k,p) in recovered:
                require(supplied==b'','duplicate authenticated chain')
                value=recovered[k,p]
            else:
                require(digest(supplied),'missing historical event state')
                value=supplied
            obj=Event(k,p,until,value)
            if (k,p) in components:components[k,p]=True
        require(i<count,'unknown occurrence certificate')
        points[i]=obj.digest();anchors.append(obj)
    require(all(components.values()),'unanchored disclosed chain component')
    if type(path) is list:
        from explicit_validity_path import verify
        require(len(path)==3 and path[0]==b'AVcuts01','unexpected explicit native layout')
        verify(count,points,path[1],path[2],root)
    else:
        verify_points(count,uniform,points,path,root)
    assigned=assign(anchors,requests)
    require({i for i in assigned if i is not None}==set(range(len(anchors))),'unused historical evidence')
    known={}
    for k,prior,seed,ps in segments:
        for j,p in enumerate(ps):
            known[k,p]=(prior,ps,j)
    seen=set();result=[]
    for (k,lo,hi,latest),i in zip(requests,assigned,strict=True):
        obj=anchors[i] if i is not None else None
        if not isinstance(obj,Event) or obj.pos<lo:
            result.append(());continue
        require((k,obj.pos) in known,'undisclosed requested record')
        prev,positions,j=known[k,obj.pos]
        if latest: values=(obj.pos,)
        else:
            require(prev<=lo,'left end of chain is incomplete')
            values=positions[bisect_left(positions,lo,0,j+1):j+1]
        seen.update((k,p) for p in values)
        result.append(tuple((p,payload[p]) for p in values))
    require(len(seen)==len(recovered),'unrequested chain occurrences')
    return tuple(result)
