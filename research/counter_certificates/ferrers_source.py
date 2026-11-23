"""Complete cold Ferrers or conventional index acquisition under the unchanged cumulative original mapper statement."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from heapq import merge
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import ferrers_profile as staircase
import nested_postings as posts
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
import shared_manifest_source as carry
from checkpoint_service import State


MODES=('ferrers','residual','post','endpoints','columns','bitmap')


def public_groups(frame):
    degree=[ref.count for _,ref in frame.rows];edge=[(ref.first-frame.base,ref.last-frame.base) for _,ref in frame.rows]
    return degree,edge


def certain(d,edge):
    lo,hi=edge
    if d==hi-lo+1:return d,True
    return min(2,d),False


def encodings(m,rows):
    f=staircase.Matrix.from_rows(m,rows);deg=f.degrees;edge=[(v[0],v[-1]) if v else (-1,-1) for v in rows]
    residual=[() if certain(d,e)[1] else r[1:-1] for d,e,r in zip(deg,edge,rows,strict=True)]
    r=staircase.Matrix.from_rows(m,residual);columns=[[] for _ in range(m)]
    for i,row in enumerate(rows):
        for p in row:columns[p].append(i)
    bitmap=staircase.Bits()
    for row in rows:
        mask=0
        for p in row:mask|=1<<p
        bitmap.write(mask,m)
    return {'ferrers':list(f.payload()),'residual':list(r.payload()),'post':staircase.posting(rows,m),
            'endpoints':staircase.posting(rows,m,bounds=True),'columns':[staircase.encode_fanout(f.fanout),staircase.posting(columns,len(rows))],
            'bitmap':bytes(bitmap.data)},f,r


class Frame:
    def __init__(self,frame,method,payload):
        self.base=frame.base;self.m=frame.count;self.method=method;deg,edges=public_groups(frame);self.edge=edges;self.degree=deg;self.matrix=None
        if method in ('ferrers','residual'):
            d=deg if method=='ferrers' else [n-certain(n,e)[0] for n,e in zip(deg,edges,strict=True)]
            self.matrix=staircase.Matrix.decode(self.m,d,payload)
        elif method in ('post','endpoints'):
            self.rows=staircase.posting_read(self.m,deg,edges if method=='endpoints' else None,payload)
        elif method=='columns':
            fan=staircase.decode_fanout(self.m,len(deg),payload[0]);cols=staircase.posting_read(len(deg),fan,None,payload[1]);self.rows=[[] for _ in deg]
            for p,items in enumerate(cols):
                for i in items:self.rows[i].append(p)
        else:
            require(method=='bitmap','unknown complete incidence format');src=staircase.ParseBits(payload);self.rows=[]
            for _ in deg:
                mask=src.read(self.m); row=[]
                while mask:
                    v=mask&-mask;row.append(v.bit_length()-1);mask^=v
                self.rows.append(row)
            src.finish()

    def row(self,i,lo,hi,last=False):
        if self.matrix is None:
            a=self.rows[i];u=bisect_left(a,lo);v=bisect_left(a,hi);return tuple(a[max(u,v-1) if last else u:v])
        if self.method=='ferrers':return self.matrix.window(i,lo,hi,last)
        d=self.degree[i];left,right=self.edge[i]
        if certain(d,(left,right))[1]:
            l=max(lo,left);r=min(hi,right+1);return tuple(range(max(l,r-1) if last else l,r))
        endpoints=[v for v in (left,right) if lo<=v<hi];inside=self.matrix.window(i,lo,hi,last)
        if last:
            matches=[*inside,*endpoints];return (max(matches),) if matches else ()
        return tuple(merge(inside,endpoints))


class History:
    def __init__(self,views):self.views=views;self.blocks=[];self.by_key=defaultdict(list);self.raw_hash={}

    def index(self,frame,block):
        epoch=len(self.blocks)
        self.blocks.append(block)
        for i,(key,ref) in enumerate(frame.rows):
            self.by_key[key].append((ref.first,ref.last,epoch,i))

    def install(self,frame,method,code,digests,*,already_licensed=False):
        block=Frame(frame,method,code)
        if block.matrix is not None and method=='ferrers':union=[i for i,c in enumerate(block.matrix.fanout) if c]
        elif method=='residual':
            marked=[int(v>0) for v in block.matrix.fanout];ranges=[0]*(frame.count+1)
            for d,(l,r) in zip(block.degree,block.edge,strict=True):
                if certain(d,(l,r))[1]:ranges[l]+=1;ranges[r+1]-=1
                else:marked[l]=1;marked[r]=1
            covering=0;union=[]
            for p,c in enumerate(marked):
                covering+=ranges[p]
                if c or covering:union.append(p)
        else:union=sorted({p for i in range(len(frame.rows)) for p in block.row(i,0,frame.count)})
        require(type(digests)is bytes and len(digests)==32*len(union),'different union of authentic original bodies')
        raw={u:digests[32*j:32*j+32] for j,u in enumerate(union)}
        for i,(_,ref) in enumerate(frame.rows):
            if already_licensed:continue
            positions=block.row(i,0,frame.count);require(len(positions)==ref.count and positions[0]+frame.base==ref.first
                    and positions[-1]+frame.base==ref.last and all(a<b for a,b in zip(positions,positions[1:])),
                    'decoded row differs from actual native count, extrema or ordering')
            peaks=[]
            for j,p in enumerate(positions):
                require(0<=p<frame.count and p in raw,'unbound original position');posts.carry(j,peaks,posts.atom(frame.base+p,raw[p]),posts.join)
            require(posts.fold(peaks,posts.join)==ref,'decoded complete row does not open its genuine keyed group')
        self.index(frame,block)
        self.raw_hash.update((frame.base+p,h) for p,h in raw.items())

    def select(self,key,lo,hi,last=False):
        if lo==hi:return ()
        rows=self.by_key.get(key,());i=bisect_left(rows,lo,key=lambda r:r[1]);j=bisect_left(rows,hi,key=lambda r:r[0]);found=[]
        if last:i=max(i,j-1)
        for t in range(i,j):
            _,_,idx,k=rows[t];b=self.blocks[idx];a=max(0,lo-b.base);z=min(b.m,hi-b.base)
            found.extend(b.base+p for p in b.row(k,a,z,last))
        return tuple(found)

    def determine(self,requests):
        result=[];pins={}
        for e,n,h,name,lo,hi,last,mapping in requests:
            require(type(e)is int and 0<=e<len(self.views),'out-of-range historical source epoch');view=self.views[e]
            require(view.mapping==mapping and all(type(v)is int for v in (n,lo,hi)) and 0<=lo<=hi<=n<=view.size and type(last)is bool,'wrong original date, map root or window')
            key=(e,n);require(pins.setdefault(key,h)==h,'contradictory earlier raw pins');result.append(self.select(route(name),lo,hi,last))
        return result,pins

    def proof(self,requests,tree,raw):
        selected,pins=self.determine(requests);p=sorted(set(v for row in selected for v in row))
        bridges=[list(consistency_path(tree.at(self.views[e].size),n)) for e,n in sorted(pins)]
        return [b'FEread01',[raw[i] for i in p],bridges]

    def read(self,requests,packet):
        tag,bodies,bridges=packet;require(tag==b'FEread01','wrong original payload envelope');selected,pins=self.determine(requests)
        require(len(bridges)==len(pins),'wrong number of raw prefix attachments')
        for (e,n),path in zip(sorted(pins),bridges,strict=True):
            view=self.views[e];verify_consistency(n,view.size,pins[e,n],view.raw,tuple(path))
        positions=sorted(set(v for row in selected for v in row));require(len(positions)==len(bodies),'missing or duplicate original bodies')
        by=dict(zip(positions,bodies,strict=True))
        for p,v in by.items():require(type(v)is bytes and TreeHash.leaf(v)==self.raw_hash[p],'different original raw body')
        return tuple(tuple((p,by[p]) for p in row) for row in selected)


def accept(trust,host,notes,packet):
    tag,receipt,signed,normalized,layout,raw_hashes=packet;require(tag==b'FEcover1','wrong cumulative original source format')
    with TemporaryDirectory() as td:
        f=Path(td)/'original';f.write_bytes(receipt);source=carry.verify(trust,f,host,signed,normalized,notes)
    require(len(layout)==len(raw_hashes)==len(source.manifests),'different original publication calendar')
    out=History(source.binary_views)
    for m,(method,code),raw in zip(source.manifests,layout,raw_hashes,strict=True):out.install(m,method,code,raw)
    return out


def snapshot(source,packet):
    _,_,_,normalized,layout,raw=packet
    return caps.encode([b'FEsnap01',[v.encode() for v in source.views],normalized,layout,raw])


def anchor(trust,stored):return sha256(b'FEbind01'+trust.rules().scope+stored).digest()


def load_snapshot(trust,pin,stored):
    from certified_mixed_name_source import read_frames
    require(anchor(trust,stored)==pin,'different independently registered complete matrix tape')
    tag,raw_views,normalized,layout,hashes=caps.decode(stored);require(tag==b'FEsnap01','wrong retained matrix snapshot')
    frames=read_frames(trust.policy,normalized,0);require(len(frames)==len(layout)==len(hashes) and len(raw_views)==1+len(frames),'wrong snapshot extent')
    result=History([State.decode(s) for s in raw_views])
    for m,(method,data),raw in zip(frames,layout,hashes,strict=True):result.install(m,method,data,raw,already_licensed=True)
    return result
