"""One anchored point per contiguous global rank interval or per single-key raw-coordinate window."""

from bisect import bisect_left
from collections import defaultdict
from functools import cached_property
from hashlib import sha256
from struct import pack

from compact_snapshot_hash import get_points,put_points
from ct_cold_disclosure import TreeHash,visit
from monotone_graph import Reader
from packed_digit_runs import require
from rank_envelope_batch import Windows
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
from rank_page_cover import split_size
from vindex_history import digest,uint
from successor_rank_layout import Shape


G0=sha256(b'GCh0').digest()
K0=sha256(b'KCh0').digest()


def ke(k):
    require(type(k) is int and 0<=k<1<<256,'invalid finite route')
    return k.to_bytes(32,'big')


def global_step(before,k,p,h):
    return sha256(b'GCh1'+before+ke(k)+pack('>Q',p)+h).digest()


def key_step(prior,before,p,h):
    return sha256(b'KCh1'+pack('>Q',prior)+before+pack('>Q',p)+h).digest()


def successor(k,p,prior,before):
    return sha256(b'KSc1'+ke(k)+pack('>QQ',p,prior)+before).digest()


def terminal(k,after,pos,chain):
    flag=int(k is not None)+2*(after is not None)
    return sha256(b'KSt1'+bytes([flag])+(ke(k) if k is not None else b'')+
                  (ke(after) if after is not None else b'')+pack('>Q',pos)+chain).digest()


def encoded_key(k): return ke(k) if k is not None else b''


def key_field(k):
    require(type(k) is bytes and len(k) in (0,32),'invalid adjacent key')
    return int.from_bytes(k,'big') if k else None


def check_point(table,i,value):
    require(uint(i) and table.setdefault(i,value)==value,'inconsistent point authentication')


def multiproof(tree,points):
    if not points:return b''
    out=bytearray()
    ids=sorted(points)
    visit(tree.count,[(i,i+1) for i in ids],lambda a,n:out.extend(tree.at(tree.count).subroot(a,n)),
          lambda j:None,lambda a,b:None)
    return bytes(out)


def check_multi(count,root,points,wire):
    require(type(wire) is bytes,'invalid point multiproof')
    if not points:
        require(not wire and (count or root==TreeHash.empty),'unexpected unused point proof')
        return
    ids=sorted(points)
    require(uint(ids[0]) and ids[-1]<count,'point outside committed array')
    r=Reader(wire)
    h=visit(count,[(i,i+1) for i in ids],lambda a,n:r.take(32),lambda i:points[i],TreeHash.join)
    r.done()
    require(h==root,'different certified successor point array')


def point_sections(n,j):
    require(uint(j) and j<n,'point outside original rank source')
    first=0
    path=[]
    while n>1:
        cut=split_size(n)
        if j<cut:
            path.append((first+cut,n-cut,True))
            n=cut
        else:
            path.append((first,cut,False))
            first+=cut;j-=cut;n-=cut
    return list(reversed(path))


def local_root(points,a,n):
    if n==1:return points[a]
    m=split_size(n)
    return TreeHash.join(local_root(points,a,m),local_root(points,a+m,n-m))


class Index:
    def __init__(self,rows):
        """Already authenticated (route integer, original raw position, RFC leaf) triples in key/position order."""
        self.rows=tuple(rows)
        self.keys=[(k,p) for k,p,_ in rows]
        require(all(a<b for a,b in zip(self.keys,self.keys[1:])),'unsorted original occurrences')
        self.raw={}
        self.by_key=defaultdict(list)
        self.global_chains=[G0]
        self.global_tree=Directory(TreeHash,True)
        self.chains=defaultdict(lambda:[K0])
        values=[]
        for k,p,h in rows:
            require(uint(p) and digest(h) and self.raw.setdefault(p,h)==h,'invalid original occurrence')
            prev=self.by_key[k][-1]+1 if self.by_key[k] else 0
            chain=self.chains[k][-1]
            values.append((p,k,successor(k,p,prev,chain)))
            self.chains[k].append(key_step(prev,chain,p,h))
            self.by_key[k].append(p)
            g=global_step(self.global_chains[-1],k,p,h)
            self.global_chains.append(g)
            self.global_tree.append_leaf(g)
        self.occ=Directory(TreeHash,True)
        self.occ_id={}
        for p,k,h in sorted(values):
            self.occ_id[k,p]=self.occ.count
            self.occ.append_leaf(h)
        self.names=sorted(self.by_key)
        birth=sorted(self.names,key=lambda k:(self.by_key[k][0],k))
        self.head_id={k:i+1 for i,k in enumerate(birth)}
        self.next={k:(self.names[i+1] if i+1<len(self.names) else None) for i,k in enumerate(self.names)}
        self.next[None]=self.names[0] if self.names else None
        self.term=Directory(TreeHash,True)
        self.term.append_leaf(terminal(None,self.next[None],0,K0))
        for k in birth:
            self.term.append_leaf(terminal(k,self.next[k],self.by_key[k][-1]+1,self.chains[k][-1]))

    @cached_property
    def optimized(self):
        return Shape.make(len(self.rows),True).materialize(self.global_chains[1:])

    def rank_proof(self,low,high,raw,*,omit=0,optimized=False):
        require(0<=low<=high<=len(self.rows),'invalid rank interval')
        require(type(omit) is int and omit>=0,'invalid known-sibling threshold')
        tag=(b'SCopt001' if not omit else b'SCopt002') if optimized else (b'SCrank01' if not omit else b'SCrank02')
        if low==high:return [tag,b'',[],[],b'']+([omit] if omit else [])
        wanted=[(k,p) for k,p,_ in self.rows[low:high]]
        positions=sorted({p for _,p in wanted})
        cut=self.global_tree.at(len(self.rows))
        path=Shape.make(len(self.rows),optimized).path(high-1)
        supplied=b''.join((self.optimized[1][a,w] if optimized else cut.subroot(a,w))
                          for a,w,_ in path if not (w<=omit and max(0,low-1)<=a and a+w<=high))
        return [tag,self.global_chains[low] if low else b'',[[ke(k),p] for k,p in wanted],[raw[p] for p in positions],
                supplied]+([omit] if omit else [])

    def global_window(self,k,lo,hi,last,raw):
        require(0<=lo<=hi and type(last) is bool,'bad global window')
        if lo==hi or not self.rows:return [b'SCglob01',0,None,None,[],[],b'']
        left=bisect_left(self.keys,(k,lo));right=bisect_left(self.keys,(k,hi))
        if last:left=max(left,right-1)
        prior=None
        if left:
            q,p,h=self.rows[left-1]
            prior=[ke(q),p,h,self.global_chains[left-1] if left>1 else b'']
        after=None
        if right<len(self.rows):
            q,p,h=self.rows[right]
            after=[ke(q),p,h]
        rank=right if after else right-1
        ps=[p for _,p,_ in self.rows[left:right]]
        return [b'SCglob01',rank,prior,after,ps,[raw[p] for p in ps],b''.join(inclusion_path(self.global_tree.at(len(self.rows)),rank))]

    def key_batch(self,qs,raw):
        """Any number of complete/latest windows from this one covering source. Cross-key raw bodies are shared."""
        keys=sorted(qs)
        proof=[]
        output=set()
        anchorset,heads=set(),set()
        for k in keys:
            ps=self.by_key.get(k,())
            wanted=set()
            for lo,hi,last in qs[k]:
                a,b=bisect_left(ps,lo),bisect_left(ps,hi)
                wanted.update(ps[max(a,b-1) if last else a:b])
            points=sorted(wanted)
            output.update(points)
            demand=scope(qs[k],points)
            if not demand.starts:
                proof.append([b'',[]]);continue
            if not ps:
                ix=bisect_left(self.names,k)
                prev=self.names[ix-1] if ix else None
                nxt=self.next[prev]
                pos=self.by_key[prev][-1]+1 if prev is not None else 0
                state=self.chains[prev][-1] if prev is not None else K0
                i=self.head_id.get(prev,0)
                heads.add(i)
                proof.append([b'',[0,i,encoded_key(prev),encoded_key(nxt),pos,state if pos else b'']])
                continue
            # Coalesce adjacent request bands that have no original occurrence in the gap.
            bands=[]
            for i,(lo,hi) in enumerate(zip(demand.starts,demand.ends)):
                if bands and bisect_left(ps,bands[-1][2])==bisect_left(ps,lo):
                    bands[-1][0]=i;bands[-1][2]=hi
                else: bands.append([i,lo,hi])
            parts=[]
            for end,lo,hi in bands:
                a,b=bisect_left(ps,lo),bisect_left(ps,hi)
                seed=([ps[a-1]+1,self.chains[k][a]] if a else [])
                if b<len(ps):
                    p=ps[b];i=self.occ_id[k,p];anchorset.add(i)
                    parts.append([end,seed,0,i,p])
                else:
                    i=self.head_id[k];heads.add(i)
                    parts.append([end,seed,1,i,encoded_key(self.next[k])])
            proof.append([put_points(points) if points else b'',[1,*parts]])
        return [b'SCkeys01',proof,[raw[p] for p in sorted(output)],multiproof(self.occ,anchorset),multiproof(self.term,heads)]


def scope(queries,positions):
    # The original cutoff was authenticated before this routine. The remaining problem is sorted-ordinal completeness.
    ranges=[]
    for lo,hi,last in queries:
        require(uint(lo) and uint(hi) and lo<=hi and type(last) is bool,'invalid original window')
        end=bisect_left(positions,hi)
        start=positions[end-1] if last and end and positions[end-1]>=lo else lo
        ranges.append((start,hi))
    w=Windows(ranges)
    require(all(w.count(p,p+1) for p in positions),'unrequested returned occurrence')
    return w


def read_rank(n,root,lo,hi,packet,raw_size=None,*,optimized=False):
    require(type(packet) is list and len(packet) in (5,6),'invalid rank framing')
    tag,seed,rows,bodies,path=packet[:5]
    omit=packet[5] if len(packet)==6 else 0
    fixed,local=(b'SCopt001',b'SCopt002') if optimized else (b'SCrank01',b'SCrank02')
    require(type(omit) is int and omit>=0 and (tag==local and len(packet)==6 and omit>0 or
            tag==fixed and len(packet)==5) and uint(lo) and uint(hi) and lo<=hi<=n,'bad rank query')
    if lo==hi:
        require(n or root==TreeHash.empty,'different empty rank source')
        require((seed,rows,bodies,path)==(b'',[],[],b''),'unused empty-rank proof')
        return ()
    require(len(rows)==hi-lo and (digest(seed) if lo else seed==b''),'incomplete rolling rank range')
    ids=[(key_field(k),p) for k,p in rows]
    require(all(k is not None and uint(p) and (raw_size is None or p<raw_size) for k,p in ids) and
            all(a<b for a,b in zip(ids,ids[1:])),'wrong rank sequence')
    positions=sorted({p for _,p in ids})
    require(len(bodies)==len(positions) and all(type(v) is bytes for v in bodies),'incomplete rank record table')
    records=dict(zip(positions,bodies,strict=True))
    hashed={p:TreeHash.leaf(v) for p,v in records.items()}
    state=seed if lo else G0
    known={lo-1:state} if lo and omit else {}
    for i,(k,p) in enumerate(ids,lo):
        state=global_step(state,k,p,hashed[p])
        if omit:known[i]=state
    require(type(path) is bytes and len(path)%32==0,'malformed authenticated rank')
    r=Reader(path)
    layout=Shape.make(n,optimized)
    for a,w,left in layout.path(hi-1):
        sibling=(layout.fold(known,a,w) if w<=omit and max(0,lo-1)<=a and a+w<=hi else r.take(32))
        state=TreeHash.join(state,sibling) if left else TreeHash.join(sibling,state)
    r.done()
    require(state==root,'different licensed global-prefix rank')
    return tuple((k,p,records[p]) for k,p in ids)


def global_value(n,root,k,lo,hi,last,packet,size,*,raw_hashes=None):
    tag,rank,prior,after,ps,bs,path=packet
    require(tag==b'SCglob01' and uint(lo) and uint(hi) and lo<=hi<=size and type(last) is bool,'bad semantic window')
    if lo==hi or not n:
        require(n or root==TreeHash.empty,'different empty semantic source')
        require((rank,prior,after,ps,bs,path)==(0,None,None,[],[],b''),'unneeded global proof')
        return (),None
    require(uint(rank) and rank<n and (after is not None or rank==n-1) and len(ps)==len(bs)
            and (not last or len(ps)<=1),'wrong global right anchor')
    b=rank if after else n
    a=b-len(ps)
    require(a>=0 and ((a>0)==(prior is not None)),'incorrect global left edge')
    state=G0
    prev=None
    if prior is not None:
        key,pos,raw,before=prior;prior_key=key_field(key)
        require(prior_key is not None and uint(pos) and pos<size and digest(raw)
                and (digest(before) if a>1 else before==b''),'invalid original predecessor')
        prev=prior_key,pos
        require((last and ps) or prev<(k,lo),'omitted first original occurrence')
        state=global_step(before if a>1 else G0,prior_key,pos,raw)
    for p,v in zip(ps,bs,strict=True):
        require(uint(p) and lo<=p<hi and type(v) is bytes and (prev is None or prev<(k,p)),'bad returned original tuple')
        state=global_step(state,k,p,TreeHash.leaf(v) if raw_hashes is None else raw_hashes[p])
        prev=k,p
    if after is not None:
        key,p,raw=after;next_key=key_field(key)
        require(next_key is not None and uint(p) and p<size and digest(raw) and (next_key,p)>=(k,hi),'incorrect right successor')
        state=global_step(state,next_key,p,raw)
    require(type(path) is bytes and len(path)%32==0,'invalid point path')
    return tuple(zip(ps,bs,strict=True)),state


def read_global(n,root,k,lo,hi,last,packet,size):
    result,state=global_value(n,root,k,lo,hi,last,packet,size)
    if state is not None:
        path=packet[-1]
        verify_inclusion(n,packet[1],state,root,tuple(path[i:i+32] for i in range(0,len(path),32)))
    return result


def read_key_batch(n,d,root,heads,qs,packet,size):
    tag,table,bodies,occpath,headpath=packet
    keys=sorted(qs)
    require(tag==b'SCkeys01' and len(keys)==len(table),'wrong successor batch')
    lists={}
    for k,(coords,_) in zip(keys,table,strict=True):
        r=Reader(coords);ps=tuple(get_points(r,n,size)) if coords else ()
        r.done()
        lists[k]=ps
    allp=sorted({p for ps in lists.values() for p in ps})
    require(len(allp)==len(bodies) and all(type(v) is bytes for v in bodies),'incomplete authenticated output table')
    raw=dict(zip(allp,bodies,strict=True));leaf={p:TreeHash.leaf(v) for p,v in raw.items()}
    os,ts={},{}
    result={}
    for k,(_,proof) in zip(keys,table,strict=True):
        ps=lists[k]
        w=scope(qs[k],ps)
        if not w.starts:require(proof==[],'unused empty-window anchor')
        elif proof and proof[0]==0:
            _,idx,l,r,plus,c=proof
            a,b=key_field(l),key_field(r)
            require(not ps and (a is None or a<k) and (b is None or k<b) and (idx==0)==(a is None)
                    and uint(plus) and plus<=size and ((a is None)==(plus==0))
                    and (digest(c) if plus else c==b''),'false absence or unlicensed terminal gap')
            check_point(ts,idx,terminal(a,b,plus,c if plus else K0))
        else:
            require(type(proof) is list and proof and proof[0]==1,'missing coordinate licence')
            start=0
            for end,seed,kind,idx,guard in proof[1:]:
                require(uint(end) and start<=end<len(w.starts),'wrong request band')
                lo,hi=w.starts[start],w.ends[end];start=end+1
                if seed:
                    require(len(seed)==2 and uint(seed[0]) and 0<seed[0]<=lo and digest(seed[1]),'wrong left prefix coordinate')
                    prev,chain=seed
                else:prev,chain=0,K0
                for p in ps[bisect_left(ps,lo):bisect_left(ps,hi)]:
                    require(prev<=p,'reordered original occurrence')
                    chain=key_step(prev,chain,p,leaf[p]);prev=p+1
                if kind==0:
                    require(uint(guard) and hi<=guard<size and prev<=guard,'wrong right successor')
                    check_point(os,idx,successor(k,guard,prev,chain))
                else:
                    after=key_field(guard)
                    require(kind==1 and idx>0 and 0<prev<=hi and (after is None or k<after),'invalid terminal head')
                    check_point(ts,idx,terminal(k,after,prev,chain))
            require(start==len(w.starts),'unproved remaining part of a key window')
        for lo,hi,last in qs[k]:
            a,b=bisect_left(ps,lo),bisect_left(ps,hi)
            result[k,lo,hi,last]=tuple((p,raw[p]) for p in ps[max(a,b-1) if last else a:b])
    check_multi(n,root,os,occpath);check_multi(d+1,heads,ts,headpath)
    return result,dict(successor_points=len(os),terminal_points=len(ts),point_siblings=(len(occpath)+len(headpath))//32)
