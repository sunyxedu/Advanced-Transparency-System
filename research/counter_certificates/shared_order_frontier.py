"""One native digest tree for two ranks, with complete, guarded windows under a registered sorted-rank invariant."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require


def join(a,b):
    return a[0]+b[0],sha256(b"SOjoin01"+pack(">Q",a[0])+a[1]+pack(">Q",b[0])+b[1]).digest()


EMPTY=(0,sha256(b"SOempty1").digest())


@dataclass(frozen=True,slots=True)
class Row:
    x:int
    y:int
    key:int
    pos:int
    raw:bytes

    def digest(self):
        require(all(type(k) is int and 0<=k<1<<64 for k in (self.x,self.y,self.pos)) and
                type(self.key) is int and 0<=self.key<1<<256 and type(self.raw) is bytes and len(self.raw)==32,
                "invalid occurrence identity")
        return 1,sha256(b"SOentry1"+pack(">QQ",self.x,self.y)+self.key.to_bytes(32,"big")
                        +pack(">Q",self.pos)+self.raw).digest()


def morton(x,y,bits):
    value=0
    for b in reversed(range(bits)):
        value=4*value+2*((x>>b)&1)+((y>>b)&1)
    return value


class Archive:
    def __init__(self,records,layout="morton"):
        data=list(records)
        require(layout in ("morton","chronological","keyed"),"unknown rank layout")
        require(all(a[:2]<b[:2] for a,b in zip(data,data[1:])),"source occurrences must be distinct and chronological")
        n=len(data)
        self.keys=sorted((k,p) for p,k,_ in data)
        rank={v:i for i,v in enumerate(self.keys)}
        self.rows=[Row(i,rank[k,p],k,p,h) for i,(p,k,h) in enumerate(data)]
        self.sorted_rows=sorted(self.rows,key=lambda r:r.y)
        bits=(n-1).bit_length() if n else 0
        if layout=="morton":
            code=lambda r:morton(r.x,r.y,bits)
        else:
            code=(lambda r:r.x) if layout=="chronological" else (lambda r:r.y)
        items=sorted((code(r),r.x) for r in self.rows)
        coordinates=[a for a,_ in items]
        self.order=[x for _,x in items]
        self.physical={x:j for j,x in enumerate(self.order)}
        self.nodes=[];self.refs=[]
        def tree(lo,hi):
            if hi-lo==1:
                node=self.order[lo]
                ref=self.rows[node].digest()
            else:
                diff=(coordinates[lo]^coordinates[hi-1]).bit_length()-1
                split=bisect_left(coordinates,((coordinates[lo]>>diff)|1)<<diff,lo,hi)
                a,b=tree(lo,split),tree(split,hi)
                node=(a,b,split)
                ref=join(self.refs[a],self.refs[b])
            ptr=len(self.nodes)
            self.nodes.append(node);self.refs.append(ref)
            return ptr
        self.top=tree(0,n) if n else None
        self.root=self.refs[self.top] if n else EMPTY

    def program(self,chosen):
        selected=sorted(self.physical[x] for x in chosen)
        code=bytearray();hidden=[];data=[]
        def emit(v,lo,hi):
            if lo==hi:
                code.append(0);hidden.append(self.refs[v]);return
            node=self.nodes[v]
            if type(node) is int:
                code.append(1)
                row=self.rows[node]
                data.append([row.x,row.y,row.key,row.pos,row.raw]);return
            a,b,split=node
            mid=bisect_left(selected,split,lo,hi)
            emit(a,lo,mid);emit(b,mid,hi);code.append(2)
        if self.top is not None:
            emit(self.top,0,len(selected))
        return [bytes(code),hidden,data]

    def prove(self,queries,raw):
        chosen=set();out=set();claims=[]
        for q in queries:
            if q[0]==0:
                _,a,b=q;require(0<=a<=b<=len(self.rows),"invalid chronological rank window")
                chosen.update(range(a,b));out.update(self.rows[i].pos for i in range(a,b));claims.append(None)
                continue
            _,k,lo,hi,last=q
            if lo==hi:
                claims.append(None);continue
            b=bisect_left(self.keys,(k,hi))
            a=b if last else bisect_left(self.keys,(k,lo))
            claims.append(b if last else [a,b])
            for j in range(max(0,a-1),min(len(self.keys),b+1)):
                row=self.sorted_rows[j];chosen.add(row.x)
                if row.key==k and lo<=row.pos<hi and (not last or j==b-1):
                    out.add(row.pos)
        inner=self.program(chosen)
        for row in inner[2]:
            if row[3] in out:
                row.pop()  # Recover the original hash from the once-delivered raw body.
        return caps.encode([b"SOproof1",claims,inner,[[p,raw[p]] for p in sorted(out)]])


def restore(expected,program,*,root_binding=None,raw_hashes=None):
    code,hidden,data=program
    require(type(code) is bytes and type(hidden) is list and type(data) is list,"malformed native proof")
    hs=iter(hidden);rs=iter(data);stack=[];by_x={};by_y={}
    for op in code:
        if op==0:
            n,h=next(hs,(None,None))
            require(type(n) is int and 0<n<=expected[0] and type(h) is bytes and len(h)==32,"invalid hidden range")
            stack.append((n,h))
        elif op==1:
            fields=next(rs,None)
            require(type(fields) is list and len(fields) in (4,5),"missing disclosed identity")
            if len(fields)==4:
                require(raw_hashes is not None and fields[3] in raw_hashes,"missing original raw digest source")
                fields=[*fields,raw_hashes[fields[3]]]
            row=Row(*fields);stack.append(row.digest())
            require(row.x<expected[0] and row.y<expected[0] and row.x not in by_x and row.y not in by_y,
                    "unissued or repeated rank")
            by_x[row.x]=row;by_y[row.y]=row
        else:
            require(op==2 and len(stack)>=2,"malformed native join")
            b=stack.pop();a=stack.pop();stack.append(join(a,b))
    end=object()
    require(next(rs,end) is end and next(hs,end) is end and len(stack)==int(bool(expected[0])),
            "wrong number of roots or unused proof records")
    actual=stack[0] if stack else EMPTY
    require(actual[0]==expected[0] and (root_binding(actual) if root_binding else actual)==expected,
            "wrong registered two-rank root")
    return by_x,by_y


def read(expected,queries,packet,*,root_binding=None):
    tag,claims,program,raw=caps.decode(packet)
    require(tag==b"SOproof1" and len(queries)==len(claims),"wrong query session")
    count=expected[0];used=set();entries={};result=[]
    for p,v in raw:
        require(type(p) is int and type(v) is bytes and p not in entries,"invalid shared output body")
        entries[p]=(v,TreeHash.leaf(v))
    x,y=restore(expected,program,root_binding=root_binding,raw_hashes={p:v[1] for p,v in entries.items()})
    outputs=set()
    def at(table,i):
        require(i in table,"missing selected occurrence or guard")
        r=table[i];used.add(r.x);return r
    for q,claim in zip(queries,claims,strict=True):
        if q[0]==0:
            _,a,b=q
            require(claim is None and type(a) is int and type(b) is int and 0<=a<=b<=count and b-a<=len(x),
                    "invalid chronological window")
            selected=[at(x,j) for j in range(a,b)]
        else:
            _,key,lo,hi,last=q
            require(q[0]==1 and type(key) is int and 0<=key<1<<256 and type(lo) is int and type(hi) is int and
                    0<=lo<=hi<1<<64 and type(last) is bool,"invalid keyed source request")
            if lo==hi:
                require(claim is None,"unexpected empty-range witness");result.append(());continue
            a,b=(claim,claim) if last else claim
            require(type(a) is int and type(b) is int and 0<=a<=b<=count and b-a<=len(y),"invalid guarded rank interval")
            prev=at(y,a-1) if a else None
            nxt=at(y,b) if b<count else None
            require(nxt is None or (key,hi)<=(nxt.key,nxt.pos),"unlicensed upper rank boundary")
            lower=(key,hi) if last else (key,lo)
            require(prev is None or (prev.key,prev.pos)<lower,"unlicensed lower rank boundary")
            selected=([prev] if prev is not None and prev.key==key and prev.pos>=lo else []) if last else [
                at(y,j) for j in range(a,b)]
            require(all(r.key==key and lo<=r.pos<hi for r in selected),"occurrence outside the requested key/window")
        values=[]
        for r in selected:
            require(r.pos in entries and entries[r.pos][1]==r.raw,"missing or different original body")
            values.append((r.pos,entries[r.pos][0]));outputs.add(r.pos)
        result.append(tuple(values))
    require(used==set(x) and outputs==set(entries),"unneeded occurrence or body")
    return tuple(result),dict(disclosed=len(x),siblings=len(program[1]),distinct_bodies=len(outputs))
