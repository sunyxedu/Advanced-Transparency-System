"""One birth-addressed event or gap witness for a key's complete history at any earlier raw prefix."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass,replace
from hashlib import sha256
from struct import pack

from age_biased_catalogue import geometry
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from single_successor_index import K0,key_step,ke
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True)
class Event:
    key:int
    pos:int
    until:int
    state:bytes

    def digest(self):
        return sha256(b'AVev01'+ke(self.key)+pack('>QQ',self.pos,self.until)+self.state).digest()


@dataclass(frozen=True,slots=True)
class Gap:
    low:object
    high:object
    start:int
    until:int

    def digest(self):
        flag=int(self.low is not None)|2*int(self.high is not None)
        return sha256(b'AVgap1'+bytes([flag])+(b'' if self.low is None else ke(self.low))+
                      (b'' if self.high is None else ke(self.high))+pack('>QQ',self.start,self.until)).digest()


class Nodes:
    def __init__(self,leaves,uniform):
        self.count=len(leaves)
        self.scheme=None if uniform is True else geometry(self.count) if uniform is False else uniform
        require(self.scheme is None or self.scheme.count==self.count,'incorrect native layout count')
        self.values={}
        def build(i,j):
            if j==i+1:
                value=leaves[i]
            else:
                m=self.split(i,j)
                value=branch(m-i,build(i,m),j-m,build(m,j))
            self.values[i,j]=value
            return value
        self.root=build(0,self.count)

    def split(self,i,j):
        return i+split_size(j-i) if self.scheme is None else self.scheme.split(i,j)

    def proof(self,ids):
        if not ids:
            return b''
        chunks=[]
        def walk(i,j,lo,hi):
            if lo==hi:
                chunks.append(self.values[i,j])
            elif j>i+1:
                m=self.split(i,j)
                p=bisect_left(ids,m,lo,hi)
                walk(i,m,lo,p);walk(m,j,p,hi)
        walk(0,self.count,0,len(ids))
        return b''.join(chunks)


def verify_points(n,uniform,values,proof,expected):
    require(uint(n) and n>0 and type(proof) is bytes,'incorrect validity catalogue')
    layout=None if uniform is True else geometry(n) if uniform is False else uniform
    require(layout is None or layout.count==n,'incorrect native layout count')
    ids=sorted(values)
    if not ids:
        require(not proof,'extraneous validity path')
        return
    require(uint(ids[0]) and ids[-1]<n,'invalid historical witness id')
    reader=Reader(proof)
    def tree(i,j,lo,hi):
        if lo==hi:
            return reader.take(32)
        if j==i+1:
            return values[i]
        m=i+split_size(j-i) if layout is None else layout.split(i,j)
        p=bisect_left(ids,m,lo,hi)
        return branch(m-i,tree(i,m,lo,p),j-m,tree(m,j,p,hi))
    require(tree(0,n,0,len(ids))==expected,'different certified historical validity root')
    reader.done()


class Births:
    """Untrusted fast predecessor locator using minimum raw birth position in each key subtree."""
    def __init__(self,keys,positions):
        self.keys=keys
        self.width=1<<(max(1,len(keys))-1).bit_length()
        self.data=[1<<64]*(2*self.width)
        self.data[self.width:self.width+len(keys)]=positions
        for i in range(self.width-1,0,-1):
            self.data[i]=min(self.data[2*i],self.data[2*i+1])

    def neighbors(self,key,stop):
        split=bisect_left(self.keys,key)
        def search(node,i,j,lo,hi,backward):
            if j<=lo or hi<=i or self.data[node]>=stop:
                return None
            if j==i+1:
                return self.keys[i]
            m=(i+j)//2
            children=((2*node,i,m),(2*node+1,m,j))
            for part in reversed(children) if backward else children:
                hit=search(*part,lo,hi,backward)
                if hit is not None:
                    return hit
            return None
        return (search(1,0,self.width,0,split,True),search(1,0,self.width,split,len(self.keys),False))


class History:
    def __init__(self,rows,*,uniform=False):
        self.rows=tuple(rows)
        self.uniform=uniform
        self.keys=[]
        self.where={}
        self.posts=defaultdict(list);self.ids=defaultdict(list);self.chains=defaultdict(lambda:[K0])
        self.objects=[Gap(None,None,0,0)]
        self.gaps={(None,None):0}
        self.hashes={}
        self.edits=[]
        first={}
        previous=None
        for i,(k,pos,h) in enumerate(self.rows):
            require(uint(pos) and digest(h) and self.hashes.setdefault(pos,h)==h and
                    (previous is None or previous<(k,pos)),'invalid authenticated sorted row')
            if k not in self.where:
                self.where[k]=len(self.keys);self.keys.append(k);first[k]=i
            previous=k,pos
        self.order=sorted(range(len(self.rows)),key=lambda i:(self.rows[i][1],i))
        d=len(self.keys);left=[i-1 for i in range(d)];right=[i+1 for i in range(d)]
        birth_neighbors={}
        for i in reversed(self.order):
            k=self.rows[i][0]
            if first[k]!=i:
                continue
            j=self.where[k];lo,hi=left[j],right[j]
            birth_neighbors[k]=(self.keys[lo] if lo>=0 else None,self.keys[hi] if hi<d else None)
            if lo>=0:right[lo]=hi
            if hi<d:left[hi]=lo
        for i in self.order:
            k,pos,h=self.rows[i];now=pos+1
            updates=[]
            def close(j):
                old=self.objects[j]
                require(not old.until,'previous validity already closed')
                self.objects[j]=replace(old,until=now)
                updates.append((j,self.objects[j].digest()))
            ps=self.posts[k];idx=self.ids[k];chains=self.chains[k]
            if ps:
                close(idx[-1])
            state=key_step(ps[-1]+1 if ps else 0,chains[-1],pos,h)
            at=len(self.objects)
            self.objects.append(Event(k,pos,0,state));idx.append(at);ps.append(pos);chains.append(state)
            if first[k]==i:
                lo,hi=birth_neighbors[k]
                close(self.gaps[lo,hi])
                for a,b in ((lo,k),(k,hi)):
                    self.gaps[a,b]=len(self.objects)
                    self.objects.append(Gap(a,b,now,0))
            self.edits.append((pos,updates,[v.digest() for v in self.objects[at:]]))
        self.births=Births(self.keys,[self.posts[k][0] for k in self.keys])
        self.tree=Nodes([v.digest() for v in self.objects],uniform)
        self.root=self.tree.root

    def find(self,key,hi):
        ps=self.posts.get(key,())
        n=bisect_left(ps,hi)
        if n:
            return self.ids[key][n-1],n
        return self.gaps[self.births.neighbors(key,hi)],0

    def build(self,requests,raw):
        """Requests are routed (key,lo,hi,latest). Merge nested windows with the same last anchor."""
        groups=defaultdict(list)
        assignment=[]
        for k,l,h,last in requests:
            require(uint(l) and uint(h) and l<=h<=len(raw) and type(last) is bool,'bad raw interval')
            if l==h:
                assignment.append(None);continue
            i,n=self.find(k,h)
            groups[i].append((k,l,h,last,n));assignment.append(i)
        used=sorted(groups);refs={i:j for j,i in enumerate(used)}
        records=[];wanted=set()
        for i in used:
            obj=self.objects[i]
            if isinstance(obj,Gap):
                records.append([i,0,b'' if obj.low is None else ke(obj.low),b'' if obj.high is None else ke(obj.high),obj.start,obj.until])
                continue
            pos=self.posts[obj.key];stop=groups[i][0][-1]
            begin=stop
            for k,l,h,last,n in groups[i]:
                assert k==obj.key and n==stop
                if obj.pos>=l:
                    begin=min(begin,stop-1 if last else bisect_left(pos,l,0,stop))
            if begin==stop:
                payload=obj.state
            else:
                ps=pos[begin:stop]
                wanted.update(ps)
                payload=[pos[begin-1]+1 if begin else 0,self.chains[obj.key][begin] if begin else b'',ps]
            records.append([i,1,obj.pos,obj.until,payload])
        return [b'AVquery1',[refs[i] if i is not None else -1 for i in assignment],records,
                self.tree.proof(used),[raw[p] for p in sorted(wanted)]]


def read(count,root,uniform,requests,packet):
    require(type(packet) is list and len(packet)==5 and packet[0]==b'AVquery1','wrong certified lifetime query')
    _,assignment,rows,path,bodies=packet
    require(type(rows) is list and type(assignment) is list and len(assignment)==len(requests) and len(rows)<=len(requests),
            'incorrect historical anchor assignments')
    by_row=defaultdict(list)
    answers=[()]*len(requests)
    for j,((k,l,h,last),a) in enumerate(zip(requests,assignment,strict=True)):
        require(type(a) is int and uint(l) and uint(h) and l<=h and type(last) is bool,'invalid historic window')
        if l==h:
            require(a==-1,'extra anchor for an empty window')
        else:
            require(0<=a<len(rows),'missing historical validity witness')
            by_row[a].append((j,k,l,h,last))
    require(len(by_row)==len(rows) and type(bodies) is list,'unused historical witness')
    wanted=set()
    for row in rows:
        require(type(row) is list and len(row)>=2,'invalid validity object')
        if row[1]==1 and len(row)==5 and type(row[4]) is list:
            require(len(row[4])==3 and type(row[4][2]) is list and all(uint(p) for p in row[4][2]),'bad returned positions')
            wanted.update(row[4][2])
    require(len(wanted)==len(bodies) and all(type(v) is bytes for v in bodies),'incorrect original body set')
    values=dict(zip(sorted(wanted),bodies,strict=True))
    hv={p:TreeHash.leaf(v) for p,v in values.items()}
    commitments={}
    last_id=-1
    for a,row in enumerate(rows):
        i,kind=row[:2]
        require(uint(i) and i>last_id and i<count,'noncanonical certificate order')
        last_id=i
        queries=by_row[a]
        if kind==0:
            require(len(row)==6,'incorrect absence witness')
            _,_,lo,hi,start,until=row
            require(type(lo) is bytes and type(hi) is bytes and len(lo) in (0,32) and len(hi) in (0,32) and uint(start)
                    and uint(until) and (not until or start<=until),'incorrect key gap')
            left=int.from_bytes(lo,'big') if lo else None
            right=int.from_bytes(hi,'big') if hi else None
            for j,k,l,h,latest in queries:
                require(start<=h and (not until or h<until) and (left is None or left<k) and (right is None or k<right),
                        'key not inside the licensed old gap')
            commitments[i]=Gap(left,right,start,until).digest()
            continue
        require(kind==1 and len(row)==5,'unknown historical certificate')
        _,_,end,until,body=row
        key=queries[0][1]
        require(uint(end) and uint(until) and all(k==key and end<h and (not until or h<until) for j,k,l,h,last in queries),
                'occurrence outside its certified lifetime')
        active=[v for v in queries if v[2]<=end]
        if not active:
            require(digest(body),'missing historical head state');state=body
        else:
            require(type(body) is list and len(body)==3,'missing requested window payload')
            prev,seed,ps=body
            require(uint(prev) and type(seed) is bytes and (digest(seed) if prev else seed==b'')
                    and ps and ps[-1]==end and prev<=ps[0] and all(x<y for x,y in zip(ps,ps[1:])),
                    'invalid predecessor for rolling window')
            complete=[l for _,_,l,_,last in active if not last]
            if complete:
                lower=min(complete)
                require(prev<=lower<=ps[0],'incomplete historic key window')
            else:
                require(len(ps)==1,'unrequested prior history')
            state=seed if prev else K0
            for p in ps:
                state=key_step(prev,state,p,hv[p]);prev=p+1
            for j,_,l,_,last in active:
                chosen=ps[-1:] if last else ps[bisect_left(ps,l):]
                answers[j]=tuple((p,values[p]) for p in chosen)
        commitments[i]=Event(key,end,until,state).digest()
    verify_points(count,uniform,commitments,path,root)
    return tuple(answers)
