"""Share interior native joins between two searchable rank orders while bounding range-witness overhead."""

from bisect import bisect_left
from math import isqrt
from struct import pack,unpack_from

from shared_order_frontier import Archive,EMPTY,Row,join


class Pool:
    def __init__(self,rows):
        self.refs=[r.digest() for r in rows]
        self.children=[None]*len(rows)
        self.forks={}

    def make(self,a,b):
        if a is None:return b
        if b is None:return a
        v=self.forks.get((a,b))
        if v is None:
            v=len(self.refs);self.forks[a,b]=v
            self.children.append((a,b));self.refs.append(join(self.refs[a],self.refs[b]))
        return v

    def balance(self,items):
        def build(start,end):
            if start==end:return None
            if end==start+1:return items[start]
            m=(start+end)//2
            return self.make(build(start,m),build(m,end))
        return build(0,len(items))


class Ordered:
    prove=Archive.prove

    def __init__(self,base,pool,axis,strip,partner):
        self.pool=pool
        self.rows,self.keys,self.sorted_rows=base.rows,base.keys,base.sorted_rows
        ordered=self.rows if axis==0 else self.sorted_rows
        sections=[]
        for start in range(0,len(ordered),strip):
            grouped=[];singles=[];seen=set()
            for row in ordered[start:start+strip]:
                i=row.x
                if i not in partner:
                    singles.append(i)
                elif i not in seen:
                    other=partner[i];seen.add(i);seen.add(other)
                    grouped.append(pool.make(min(i,other),max(i,other)))
            sections.append(pool.make(pool.balance(grouped),pool.balance(singles)))
        self.top=pool.balance(sections)
        self.root=pool.refs[self.top] if self.top is not None else EMPTY
        stack=[self.top] if self.top is not None else []
        self.physical={}
        while stack:
            v=stack.pop();kid=pool.children[v]
            if kid is None:
                self.physical[v]=len(self.physical)
            else:
                stack.extend(reversed(kid))
        if len(self.physical)!=len(self.rows):
            raise ArithmeticError("incomplete ranked occurrence layout")

    def program(self,chosen):
        selected=sorted(self.physical[x] for x in chosen)
        code=bytearray();hidden=[];rows=[]
        def visit(v,start,lo,hi):
            if lo==hi:
                code.append(0);hidden.append(self.pool.refs[v]);return
            kids=self.pool.children[v]
            if kids is None:
                r=self.rows[v]
                code.append(1);rows.append([r.x,r.y,r.key,r.pos,r.raw]);return
            a,b=kids;cut=start+self.pool.refs[a][0]
            m=bisect_left(selected,cut,lo,hi)
            visit(a,start,lo,m);visit(b,cut,m,hi);code.append(2)
        if self.top is not None:
            visit(self.top,0,0,len(selected))
        return [bytes(code),hidden,rows]


def build(base,budget):
    if type(budget) is not int or budget<0:
        raise ValueError("invalid maximum number of shared pairs per rank strip")
    n=len(base.rows)
    strip=max(1,2*isqrt(n)+(isqrt(n)**2!=n)*2)
    unmatched={};usage_x={};usage_y={};partner={}
    candidates=0
    for row in base.rows:
        x,y=row.x//strip,row.y//strip
        old=unmatched.pop((x,y),None)
        if old is None:
            unmatched[x,y]=row.x
            continue
        candidates+=1
        if usage_x.get(x,0)<budget and usage_y.get(y,0)<budget:
            usage_x[x]=usage_x.get(x,0)+1;usage_y[y]=usage_y.get(y,0)+1
            partner[old]=row.x;partner[row.x]=old
    pool=Pool(base.rows)
    chrono=Ordered(base,pool,0,strip,partner);keyed=Ordered(base,pool,1,strip,partner)
    pairs=len(partner)//2
    distinct=len(pool.forks)+(1 if n else 0)
    if n and distinct>2*n-1-pairs:
        raise ArithmeticError("promised native pair was not actually reused")
    return chrono,keyed,dict(occurrences=n,strip_width=strip,budget=budget,candidate_pairs=candidates,
                             shared_pairs=pairs,distinct_internal_terms=distinct,
                             saved_against_disjoint=max(0,2*n-1-distinct))


def ordinary_pool(chronological,keyed):
    pool=Pool(chronological.rows)
    roots=[]
    for tree in (chronological,keyed):
        local=[]
        for v in tree.nodes:
            local.append(v if type(v) is int else pool.make(local[v[0]],local[v[1]]))
        roots.append(local[tree.top] if local else None)
    return pool,roots


def pack_dag(rows,pool,roots):
    """Same directly addressed hash/metadata bands for every layout; original raw byte storage is separate."""
    n=len(rows);width=max(1,(len(pool.refs).bit_length()+7)//8);rank=max(1,(n.bit_length()+7)//8)
    out=bytearray(b"SOstore1"+pack(">QQBBB",n,len(pool.forks),len(roots),width,rank))
    put=lambda v,w:out.extend(v.to_bytes(w,"big"))
    for r in rows:
        put(r.y,rank);put(r.key,32);put(r.pos,8);out.extend(r.raw+pool.refs[r.x][1])
    for i in range(n,len(pool.refs)):
        l,r=pool.children[i];put(l,width);put(r,width);put(pool.refs[i][0],rank);out.extend(pool.refs[i][1])
    for ptr in roots:
        put(0 if ptr is None else ptr+1,width)
    return bytes(out)


def reopen(data):
    view=memoryview(data)
    if bytes(view[:8])!=b"SOstore1":raise ValueError("unknown rank archive")
    n,m,roots,w,rw=unpack_from(">QQBBB",view,8);start=27
    if not (1<=w<=8 and 1<=rw<=8 and roots in (1,2)):raise ValueError("invalid rank archive extent")
    if len(view)!=start+n*(rw+104)+m*(2*w+rw+32)+roots*w:raise ValueError("truncated rank archive")
    def take(s):
        nonlocal start
        v=view[start:start+s];start+=s;return bytes(v)
    def num(s):return int.from_bytes(take(s),"big")
    rows=[];refs=[]
    for x in range(n):
        row=Row(x,num(rw),num(32),num(8),take(32));ref=row.digest()
        if ref[1]!=take(32):raise ValueError("different retained leaf")
        rows.append(row);refs.append(ref)
    ordered=sorted(rows,key=lambda a:(a.key,a.pos))
    if any(v.y!=i for i,v in enumerate(ordered)) or any((a.pos,a.key)>=(b.pos,b.key) for a,b in zip(rows,rows[1:])):
        raise ValueError("incorrect source rank assignment")
    for _ in range(m):
        a,b,k=num(w),num(w),num(rw)
        if max(a,b)>=len(refs):raise ValueError("invalid earlier rank-node reference")
        actual=join(refs[a],refs[b])
        if actual!=(k,take(32)):raise ValueError("wrong shared native join")
        refs.append(actual)
    tops=[num(w) for _ in range(roots)]
    if any(t>len(refs) for t in tops):raise ValueError("missing issued top")
    return [refs[t-1] if t else EMPTY for t in tops]
