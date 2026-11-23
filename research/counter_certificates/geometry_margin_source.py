"""A universal sorted, prefix-stable route geometry directory and per-frame anonymized residual source."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack,unpack
from types import SimpleNamespace

import dual_issuer_views as dual
import external_prefix_caps as caps
import margin_issued as issued
import margin_source as margin
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import verified_journal,varint
from detached_graph_read import signed_link
from native_reorder_tape import natural,take
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from rfc_catalog_query import inclusion_path,verify_inclusion


AREA=Path('tmp/geometry-margin-source-2026-11-23')
APPROVED='d4672c65767048a028b95064640328d6f9498c22885b5729432ea9be87c0ede2'
START=sha256(b'GKstart1').digest()
EMPTY=sha256(b'GKempty1').digest()


def binding(trust,images):
    return sha256(b'GKtrust01'+bytes.fromhex(issued.IMAGE+margin.IMAGE+dual.APPROVED)+trust.raw_image+
                  trust.policy+dual.trust_digest(trust,images)).digest()


@dataclass(frozen=True)
class Source:
    bind:bytes
    epochs:int
    size:int
    raw:bytes
    views:bytes
    original_margins:bytes
    covered:int
    frames:bytes

    def journal(self):
        return b'GKclaim1'+self.bind+pack('>IQ',self.epochs,self.size)+self.raw+self.views+self.original_margins+pack('>I',self.covered)+self.frames


def authorise(trust,images,host,receipt,signed,notes):
    j=verified_journal(host,APPROVED,receipt);bound=binding(trust,images)
    require(len(j)==184 and j[:40]==b'GKclaim1'+bound,'unlicensed margin, native views or underlying mapper')
    e,n=unpack('>IQ',j[40:52]);t=int.from_bytes(j[148:152],'big')
    require(0<=t<=e<=n and 0<e<trust.rules().stride,'invalid indexed extent')
    s=Source(bound,e,n,j[52:84],j[84:116],j[116:148],t,j[152:])
    signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=s.raw),notes)
    return s


def key_bytes(k):
    if type(k) is int:
        require(0<=k<1<<256,'invalid original route');return k.to_bytes(32,'big')
    require(type(k) is bytes and len(k)==32,'expected the original 32-byte route');return k


def advance(chain,e,first,last,count):
    require(type(e) is int and 0<e<1<<32 and all(type(i) is int for i in (first,last,count)) and 0<=first<=last<1<<64
            and 1<=count<=last-first+1 and (count==1)==(first==last),'invalid native group geometry')
    return sha256(b'GKadd001'+chain+pack('>IQQQ',e,first,last,count)).digest()


def leaf(key,groups,chain):return sha256(b'GKleaf01'+key+pack('>I',groups)+chain).digest()
def fork(bit,l,r):return sha256(b'GKfork01'+bytes([bit])+pack('>Q',l[0])+l[1]+pack('>Q',r[0])+r[1]).digest()


@dataclass(frozen=True,slots=True)
class Node:
    ref:tuple
    bit:int
    minimum:bytes
    maximum:bytes
    children:tuple=()
    groups:int=0
    chain:bytes=b''


def join(bit,l,r):
    return Node((l.ref[0]+r.ref[0],fork(bit,l.ref,r.ref)),bit,l.minimum,r.maximum,(l,r))


def put(tree,key,groups,chain):
    row=Node((1,leaf(key,groups,chain)),-1,key,key,groups=groups,chain=chain)
    def change(node):
        if node is None:return row
        if node.bit<0 and node.minimum==key:return row
        difference=int.from_bytes(node.minimum,'big')^int.from_bytes(key,'big')
        split=256-difference.bit_length()
        if node.bit<0 or split<node.bit:
            return join(split,row,node) if key<node.minimum else join(split,node,row)
        side=(key[node.bit//8]>>(7-node.bit%8))&1;l,r=node.children
        return join(node.bit,l,change(r)) if side else join(node.bit,change(l),r)
    return change(tree)


def residual(base,rows,fan):
    diff=[0]*(len(fan)+1);types=Counter()
    def force(a,b):
        diff[a]+=1;diff[b]-=1
    for k,first,last,c in rows:
        a,b=first-base,last+1-base
        require(0<=a<b<=len(fan) and 0<c<=b-a and (c==1)==(b==a+1),'invalid source geometry')
        if c==b-a:force(a,b)
        else:
            force(a,a+1);force(b-1,b)
            if c>2:types[a+1,b-1,c-2]+=1
    runs=[];live=0
    for i,degree in enumerate(fan):
        live+=diff[i];left=degree-live;require(0<=left<=len(rows),'invalid residual column')
        if not left:continue
        if runs and runs[-1][1:]==(i,left):runs[-1]=runs[-1][0],i+1,left
        else:runs.append((i,i+1,left))
    require(live+diff[-1]==0,'incomplete endpoint subtraction')
    return tuple(runs),tuple((*t,k) for t,k in sorted(types.items()))


def residual_hashes(n,runs,types):
    require(type(n) is int and 0<=n<=1<<20,'invalid original extent')
    cols=bytearray(b'GKcols01'+pack('>II',n,len(runs)));kinds=bytearray(b'GKtype01'+pack('>I',len(types)))
    end=0;old=None;mass=0
    for a,b,c in runs:
        require(all(type(i) is int for i in (a,b,c)) and end<=a<b<=n and 0<c<1<<32 and (end!=a or old!=c),'noncanonical residual run')
        cols.extend(pack('>III',a,b,c));mass+=(b-a)*c;end=b;old=c
    demand=0;prior=None
    for a,b,q,m in types:
        require(all(type(i) is int for i in (a,b,q,m)) and 0<=a<b<=n and 0<q<b-a and 0<m<1<<32 and
                (prior is None or prior<(a,b,q)),'invalid residual row type')
        kinds.extend(pack('>IIII',a,b,q,m));demand+=q*m;prior=a,b,q
    require(demand==mass,'inconsistent residual marginal totals')
    return sha256(cols).digest(),sha256(kinds).digest()


@dataclass(frozen=True)
class Frame:
    epoch:int
    base:int
    width:int
    raw:bytes
    keys:int
    directory:bytes
    columns:bytes
    types:bytes

    def leaf(self):
        require(type(self.epoch) is int and 0<=self.epoch<1<<32 and 0<=self.base<1<<64 and 0<=self.width<=1<<20 and
                0<=self.keys<1<<64 and all(type(v) is bytes and len(v)==32 for v in (self.raw,self.directory,self.columns,self.types)),
                'invalid historical geometry frame')
        return TreeHash.leaf(b'GKframe1'+pack('>IQI',self.epoch,self.base,self.width)+self.raw+pack('>Q',self.keys)+
                             self.directory+self.columns+self.types)


def open_frame(source,frame,path):
    require(0<=frame.epoch<=source.covered and frame.base+frame.width<=source.size,'outside historical coverage')
    verify_inclusion(source.covered+1,frame.epoch,frame.leaf(),source.frames,tuple(path));return frame


def open_frames(source,frames,path):
    rows={}
    for f in frames:
        require(rows.setdefault(f.epoch,f)==f and 0<=f.epoch<=source.covered and f.base+f.width<=source.size,'invalid supplied historical frame')
    ids=sorted(rows);require(ids and type(path) is bytes and len(path)%32==0,'missing or malformed frame batch')
    words=iter(path[i:i+32] for i in range(0,len(path),32))
    def missing(a,n):
        value=next(words,None);require(value is not None,'incomplete frame proof');return value
    got=visit(source.covered+1,[(i,i+1) for i in ids],missing,lambda i:rows[i].leaf(),TreeHash.join)
    require(got==source.frames and next(words,None) is None,'wrong ancestral frame catalogue');return rows


def read_residual(frame,runs,types):
    runs=tuple(map(tuple,runs));types=tuple(map(tuple,types))
    require(residual_hashes(frame.width,runs,types)==(frame.columns,frame.types),'incorrect anonymous residual margin')
    return runs,types


def partition_named(frame,runs,types,selected):
    """Split verified anonymous classes into named requested residual rows and the remaining exchangeable multiplicities."""
    read_residual(frame,runs,types);left=Counter({(a,b,q):m for a,b,q,m in types});named={};fixed={}
    for key,geometry in selected.items():
        hit=next(((f,l,c) for e,f,l,c in geometry if e==frame.epoch),None)
        if hit is None:continue
        first,last,count=hit;a,b=first-frame.base,last-frame.base+1
        require(0<=a<b<=frame.width,'opened route disagrees with original frame base')
        if count==b-a:fixed[key]=((a,b),)
        else:
            fixed[key]=((a,a+1),(b-1,b))
            if count>2:
                t=(a+1,b-1,count-2);require(left[t]>0,'named residual has no authentic multiplicity')
                left[t]-=1;named[key]=t
    return fixed,named,dict(+left)


class Archive:
    def __init__(self,records):
        self._build((base,len(fan),rows,raw,*residual(base,rows,fan)) for base,rows,fan,raw,*_ in records)

    @classmethod
    def from_residual_frames(cls,frames):
        result=cls.__new__(cls);result._build(frames);return result

    def _build(self,frames):
        initial=residual_hashes(0,(),())
        self.frames=[Frame(0,0,0,TreeHash.empty,0,EMPTY,*initial)];self.roots=[None];self.residuals=[((),())]
        self.histories={};self.catalogue=Directory(TreeHash,True);self.catalogue.append_leaf(self.frames[0].leaf());heads={}
        tree=None;end=0
        for e,(base,width,rows,raw,runs,types) in enumerate(frames,1):
            require(base==end and width>0,'different original source prefix');end+=width
            cs,ts=residual_hashes(width,runs,types)
            for key,f,l,c in rows:
                history=self.histories.setdefault(key,[]);require(not history or history[-1][0]<e,'duplicate group in frame')
                history.append((e,f,l,c));heads[key]=advance(heads.get(key,START),e,f,l,c)
                tree=put(tree,key,len(history),heads[key])
            count,digest=tree.ref if tree else (0,EMPTY)
            record=Frame(e,base,width,raw,count,digest,cs,ts)
            self.frames.append(record);self.catalogue.append_leaf(record.leaf());self.roots.append(tree);self.residuals.append((runs,types))

    def frame(self,e):
        return self.frames[e],tuple(inclusion_path(self.catalogue.at(len(self.frames)),e))

    def frame_proof(self,epochs):
        ids=sorted(set(epochs));cut=self.catalogue.at(len(self.frames));out=[]
        require(ids and 0<=ids[0]<=ids[-1]<cut.n,'bad historical frame selection')
        visit(cut.n,[(i,i+1) for i in ids],lambda a,n:out.append(cut.subroot(a,n)),lambda i:None,lambda a,b:None)
        return b''.join(out)


def job(trust,images,fan,views,records,stop):
    """records need only contain the chosen prefix and its final MF inclusion path, without future frame metadata."""
    E=int.from_bytes(fan[88:92],'big');n=int.from_bytes(fan[80:88],'big')
    require(type(stop) is int and 0<=stop<=E and len(records)>=stop and issued.statement(fan,views)[:8]==b'MIclaim1',
            'invalid authentic projection cut')
    ar=Archive(records[:stop]);native=Directory(TreeHash,False);wire=bytearray(b'GKinput1'+bytes.fromhex(issued.IMAGE+margin.IMAGE)+fan+bytes.fromhex(dual.APPROVED)+views+
                                         pack('>I',stop));offsets={}
    for e,(base,rows,fanout,raw,path) in enumerate(records[:stop],1):
        width=len(fanout)
        native.append_leaf(margin.leaf(e,base,width,raw,margin.fields(rows,fanout)))
        wire.extend(pack('>I',width)+raw+pack('>I',len(rows)))
        for key,f,l,c in rows:
            offsets.setdefault('route',len(wire));wire.extend(key);offsets.setdefault('extent',len(wire))
            wire.extend(pack('>QQQ',f,l,c))
        for c in fanout:offsets.setdefault('fanout',len(wire));wire.extend(pack('>I',c))
    if 0<stop<E:
        _,_,_,_,path=records[stop-1]
        shape=SimpleNamespace(n=E,subroot=lambda a,n:(a,n))
        coordinates=inclusion_path(shape,stop-1)
        suffix={s:h for s,h in zip(coordinates,path,strict=True) if s[0]>=stop}
        require(sum(n for a,n in suffix)==E-stop,'incomplete opaque native suffix')
        peaks=iter((1<<i,v) for i,v in reversed(list(enumerate(native.peaks))) if v is not None)
        def combine(a,w):
            if a+w<=stop:
                pw,h=next(peaks);require(pw==w,'invalid original prefix frontier');return h
            if a>=stop:
                h=suffix[a,w];offsets.setdefault('suffix',len(wire));wire.extend(h);return h
            k=split_size(w);return TreeHash.join(combine(a,k),combine(a+k,w-k))
        require(combine(0,E)==fan[156:188] and next(peaks,None) is None,'prefix tabs do not open the authenticated MF root')
    elif stop==E:require(native.root()==fan[156:188],'incorrect source frame tabs')
    expected=Source(binding(trust,images),E,n,fan[124:156],views[120:152],fan[156:188],stop,ar.catalogue.root())
    return bytes(wire),expected,ar,offsets


def _at(node,i):
    require(node is not None and 0<=i<node.ref[0],'outside sorted geometry')
    while node.children:
        left,right=node.children
        if i<left.ref[0]:node=left
        else:i-=left.ref[0];node=right
    return node


def _lower(node,k):
    rank=0
    while node.children:
        l,r=node.children
        if k<=l.maximum:node=l
        else:rank+=l.ref[0];node=r
    return rank+int(node.minimum<k)


def _history_bytes(rows):
    out=bytearray(varint(len(rows)));previous=0;position=-1
    for epoch,first,last,count in rows:
        require(epoch>previous and position<first,'nonchronological source row')
        out.extend(varint(epoch-previous-1)+varint(first-position-1)+varint(count-1))
        if count>1:out.extend(varint(last-first+1-count))
        previous,position=epoch,last
    return bytes(out)


def key_proof(archive,epoch,routes):
    keys=sorted({key_bytes(k) for k in routes});node=archive.roots[epoch]
    if not keys or node is None:return b''
    ranks=set();ids={k:i for i,k in enumerate(keys)};D=node.ref[0]
    for k in keys:
        rank=_lower(node,k)
        if rank<D and _at(node,rank).minimum==k:ranks.add(rank)
        else:
            if rank:ranks.add(rank-1)
            if rank<D:ranks.add(rank)
    ranks=sorted(ranks);out=bytearray()
    def write(v,a,l,h):
        if l>=h:
            out.extend(b'\0'+varint(v.ref[0])+v.ref[1]);return
        if v.bit<0:
            k=v.minimum
            if k in ids:out.extend(b'\1'+varint(ids[k])+_history_bytes(archive.histories[k][:v.groups]))
            else:out.extend(b'\2'+k+varint(v.groups)+v.chain)
            return
        x,y=v.children;m=a+x.ref[0];j=bisect_left(ranks,m,l,h)
        out.extend(bytes((3,v.bit)));write(x,a,l,j);write(y,m,j,h)
    write(node,0,0,len(ranks))
    return bytes(out)


def reconstruct_keys(epoch,end,routes,wire):
    """Recover candidate root and histories from the ranked witness. The caller must bind the root to an approved frame."""
    keys=sorted({key_bytes(k) for k in routes});wanted=set(keys)
    require(bool(keys) and type(epoch) is int and 0<=epoch<1<<32 and type(end) is int and 0<=end<1<<64,
            'a root-reconstructing query needs an actual route and historical boundary')
    if wire==b'':return (0,EMPTY),{k:() for k in keys}
    r=BytesIO(wire);visible=[];result={}
    def parse(parent,rank):
        tag=take(r,1)[0]
        if tag==0:
            n=natural(r);require(0<n<1<<64,'invalid opaque range');return n,take(r,32)
        if tag==3:
            bit=take(r,1)[0];require(bit>parent,'unsorted native Patricia branches')
            l=parse(bit,rank);right=parse(bit,rank+l[0]);return (l[0]+right[0],fork(bit,l,right))
        if tag==1:
            i=natural(r);require(i<len(keys),'unknown original requested route');k=keys[i];g=natural(r)
            require(0<g<=epoch,'invalid chronological history length');date=0;last=-1;rows=[];chain=START
            for _ in range(g):
                date+=1+natural(r);first=last+1+natural(r);count=1+natural(r);extra=natural(r) if count>1 else 0
                last=first+count-1+extra;require(date<=epoch and last<end,'history exceeds covering prefix')
                chain=advance(chain,date,first,last,count);rows.append((date,first,last,count))
            require(k not in result,'duplicate original key');result[k]=tuple(rows)
        else:
            require(tag==2,'unexpected sorted-geometry instruction');k=take(r,32);g=natural(r);chain=take(r,32)
            require(0<g<=epoch and k not in wanted,'opaque value for a queried route')
        require(not visible or visible[-1][0]<k,'unordered declared neighbor')
        visible.append((k,rank))
        return 1,leaf(k,g,chain)
    root=parse(-1,0);require(root[0]<1<<64 and not r.read(1),'invalid ranked geometry proof extent')
    offered=[k for k,i in visible]
    for k in keys:
        if k in result:continue
        i=bisect_left(offered,k);a=-1 if i==0 else visible[i-1][1];b=root[0] if i==len(visible) else visible[i][1]
        require(b==a+1,'a genuine route may remain in the claimed sorted gap');result[k]=()
    return root,result


def read_keys(frame,routes,wire):
    routes=tuple(routes)
    if not routes:
        require(wire==b'','surplus key proof');return {}
    root,rows=reconstruct_keys(frame.epoch,frame.base+frame.width,routes,wire)
    require(root==(frame.keys,frame.directory),'different original ranked geometry catalogue');return rows


def columns(frame,runs):
    out=[0]*frame.width
    for a,b,c in runs:out[a:b]=[c]*(b-a)
    return out


def cold_sample(case,n,through=None):
    """Publisher-side true MF metadata only. Detached readers need none of the unqueried rows in this fixture."""
    from check_online_slot_dictionary import infrastructure
    _,trust,bi,host,notes=infrastructure(case,'ordinary',Path('tmp'))
    images={'ordinary':bi,'grouped':infrastructure(case,'grouped',Path('tmp'))[2]}
    origin=margin.AREA/(case+str(n));signed,records=caps.decode((origin/'sample').read_bytes())
    t=len(records) if through is None else through;archive=Archive(records[:t])
    folder=AREA/(case+str(n)+('-through-'+str(t) if t!=len(records) else ''))
    return SimpleNamespace(trust=trust,images=images,host=host,notes=notes,signed=signed,receipt=folder/'receipt',
        folder=folder,archive=archive,original_records=records)
