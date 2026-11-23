"""Compile a date-by-current-head history from disjoint one-dimensional lifetime range circuits."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from math import isqrt
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from rfc_catalog_query import inclusion_path,verify_inclusion


@dataclass(frozen=True,slots=True)
class Ref:
    count:int
    digest:bytes

    def wire(self):return pack('>Q',self.count)+self.digest


EMPTY=Ref(0,sha256(b'LTempty1').digest())


def word(v):return type(v)is bytes and len(v)==32


def atom(key,head):
    require(word(key) and word(head),'current word must contain a routed key and actual head')
    return Ref(1,sha256(b'LTleaf01'+key+head).digest())


def join(a,b):
    require(0<a.count and 0<b.count and a.count+b.count<1<<64 and word(a.digest) and word(b.digest),'invalid native children')
    return Ref(a.count+b.count,sha256(b'LTjoin01'+a.wire()+b.wire()).digest())


class Native:
    def __init__(self):
        self.refs=[EMPTY];self.children=[None];self.atoms={};self.pairs={};self.height=[0];self.objects={}

    def leaf(self,key,head):
        k=key,head;node=self.atoms.get(k)
        if node is None:
            node=len(self.refs);self.atoms[k]=node;self.refs.append(atom(key,head));self.height.append(0)
            self.children.append(None);self.objects[node]=k
        return node

    def merge(self,a,b):
        if not a or not b:return a or b
        k=a,b;node=self.pairs.get(k)
        if node is None:
            node=len(self.refs);self.pairs[k]=node;self.refs.append(join(self.refs[a],self.refs[b]))
            self.children.append(k);self.height.append(1+max(self.height[a],self.height[b]))
        return node

    def ordered(self,items):
        """Alphabetic midpoint prefix codes keep each input at depth <= ceil(log(total/weight))+1."""
        if len(items)<2:return items[0] if items else 0
        width=sum(self.refs[i].count for i in items);bits=(width-1).bit_length()+1
        # The largest differing bit among adjacent ordered codewords splits the
        # Patricia tree. Reduce smaller splits first, using its Cartesian tree.
        operands=[]
        split_bits=[]
        before=0
        previous=None
        for item in items:
            weight=self.refs[item].count
            depth=((width-1)//weight).bit_length()+1
            code=((2*before+weight)<<depth)//(2*width)
            point=code<<(bits-depth)
            if previous is not None:
                branch=(previous^point).bit_length()
                require(point>previous,'nonincreasing weighted input codewords')
                while split_bits and split_bits[-1]<branch:
                    split_bits.pop()
                    right=operands.pop()
                    operands[-1]=self.merge(operands[-1],right)
                split_bits.append(branch)
            operands.append(item)
            previous=point
            before+=weight
        while len(operands)>1:
            right=operands.pop()
            operands[-1]=self.merge(operands[-1],right)
        return operands[0]

    def at(self,node,rank):
        require(0<=rank<self.refs[node].count,'ordinal outside historical head')
        path=[]
        while self.children[node]:
            a,b=self.children[node]
            if rank<self.refs[a].count:path.append((False,self.refs[b]));node=a
            else:path.append((True,self.refs[a]));rank-=self.refs[a].count;node=b
        return *self.objects[node],tuple(reversed(path))


def verify(root,key,proof):
    q,head,path=proof;require(q==key and type(path)is tuple,'different requested key')
    item=atom(q,head)
    for right,sibling in path:
        require(type(right)is bool,'invalid native point direction')
        item=join(sibling,item) if right else join(item,sibling)
    require(item==root,'different authorized historical root')
    return head


class Forward:
    def __init__(self,n):
        self.n=n;self.children=[None]*n;self.low=list(range(n));self.high=list(range(1,n+1));self.pairs={}

    def merge(self,a,b):
        require(self.high[a]==self.low[b],'nonconsecutive formal range operands')
        key=a,b;node=self.pairs.get(key)
        if node is None:
            node=len(self.children);self.pairs[key]=node;self.children.append(key)
            self.low.append(self.low[a]);self.high.append(self.high[b])
        return node

    def fold(self,seq):
        def part(lo,hi):
            if hi-lo==1:return seq[lo]
            mid=lo+split_size(hi-lo)
            return self.merge(part(lo,mid),part(mid,hi))
        return part(0,len(seq))

    def prefixes(self,seq,reverse=False):
        merge=(lambda a,b:self.merge(b,a)) if reverse else self.merge
        ends=[];stack=[]
        for i,item in enumerate(reversed(seq) if reverse else seq,1):
            k=i
            while not k&1:item=merge(stack.pop(),item);k>>=1
            stack.append(item);base=i-(i&-i);ends.append(merge(ends[base-1],item) if base else item)
        return list(reversed(ends)) if reverse else ends

    def sqrt(self,requests):
        outputs={}
        def sub(lo,hi,qs):
            if not qs:return
            width=hi-lo
            if width<=4:
                for a,b in qs:outputs[a,b]=self.fold(range(a,b))
                return
            unit=isqrt(width-1)+1
            blocks=[list(range(s,min(hi,s+unit))) for s in range(lo,hi,unit)]
            inside=defaultdict(list);cross=[]
            for a,b in qs:
                i=(a-lo)//unit;j=(b-1-lo)//unit
                if i==j:inside[i].append((a,b))
                else:cross.append((a,b,i,j))
            if cross:
                pfx=[self.prefixes(q) for q in blocks];sfx=[self.prefixes(q,True) for q in blocks]
                complete=[v[-1] for v in pfx];ranges={}
                for a,b,i,j in cross:
                    terms=[sfx[i][a-blocks[i][0]]]
                    if i+1<j:
                        if i+1 not in ranges:ranges[i+1]=self.prefixes(complete[i+1:])
                        terms.append(ranges[i+1][j-i-2])
                    terms.append(pfx[j][b-1-blocks[j][0]])
                    outputs[a,b]=self.fold(terms)
            for i,inner in inside.items():sub(blocks[i][0],blocks[i][-1]+1,inner)
        prefix=[i for i in requests if i[0]==0]
        suffix=[i for i in requests if i[0]!=0 and i[1]==self.n]
        if prefix:
            words=self.prefixes(range(self.n))
            outputs.update((q,words[q[1]-1]) for q in prefix)
        if suffix:
            words=self.prefixes(range(self.n),True)
            outputs.update((q,words[q[0]]) for q in suffix)
        sub(0,self.n,[i for i in requests if i not in outputs])
        return outputs

    def dyadic(self,requests):
        top=self.fold(range(self.n));outputs={}
        for a,b in requests:
            terms=[];stack=[top]
            while stack:
                u=stack.pop();l,r=self.low[u],self.high[u]
                if a<=l and r<=b:terms.append(u)
                elif l<b and a<r:
                    x,y=self.children[u];stack.extend((y,x))
            outputs[a,b]=self.fold(terms)
        return outputs


def birth_leaf(key,t):return TreeHash.leaf(b'LTbirth1'+key+pack('>Q',t))


class History:
    """Every key lives continuously from its declared birth and each new head takes effect at one release."""
    def __init__(self,epochs,lifetimes,*,method='sqrt',native=None,build_births=True,allow_gaps=False):
        require(type(epochs)is int and 0<epochs<1<<64 and method in ('sqrt','dyadic','alon','four'),'invalid release horizon or circuit')
        require(not (allow_gaps and build_births),'a first-birth table cannot attest interrupted lifetimes')
        self.epochs=epochs;self.native=Native() if native is None else native;f=self.forward=Forward(epochs)
        self.lives=tuple(lifetimes);self.by=defaultdict(list);spans=set()
        for i,(a,b,key,head) in enumerate(self.lives):
            require(type(a)is int and type(b)is int and 0<=a<b<=epochs and word(key) and word(head),'bad source lifetime')
            self.by[key].append((a,b,i));spans.add((a,b))
        self.keys=sorted(self.by) if build_births else list(self.by);self.births=Directory(TreeHash,True) if build_births else None
        for k in self.keys:
            row=self.by[k];row.sort()
            if allow_gaps:
                require(all(x[1]<=y[0] for x,y in zip(row,row[1:])),'overlapping versions')
            else:
                require(row[-1][1]==epochs and all(x[1]==y[0] for x,y in zip(row,row[1:])),'key lost, duplicated or interrupted')
            if build_births:self.births.append_leaf(birth_leaf(k,row[0][0]))
        if method=='four':
            from ordered_lifetime_ranges import fixed_four
            outputs=fixed_four(f,spans)
        elif method=='alon':
            from ordered_lifetime_ranges import compile_ranges
            outputs=compile_ranges(f,spans,lifetime_count=len(self.lives))
        else:
            outputs=f.sqrt(sorted(spans)) if method=='sqrt' else f.dyadic(sorted(spans))
        self.entry=[];self.offset=[0]*len(self.lives);self.edge={}
        for i,(a,b,k,h) in enumerate(self.lives):self.entry.append(outputs[a,b])
        lists=[[] for _ in f.children]
        for i,(_,_,k,h) in enumerate(self.lives):lists[self.entry[i]].append((True,i,self.native.leaf(k,h)))
        self.current=[0]*epochs;self.used_forward=0
        for v in reversed(range(len(f.children))):
            if not lists[v]:continue
            self.used_forward+=int(f.children[v] is not None)
            before=0;parts=[]
            for is_atom,origin,obj in lists[v]:
                if is_atom:self.offset[origin]=before
                else:self.edge[origin,v]=before
                parts.append(obj);before+=self.native.refs[obj].count
            result=self.native.ordered(parts)
            if f.children[v] is None:self.current[v]=result
            else:
                for child in f.children[v]:lists[child].append((False,v,result))
        self.roots=tuple(self.native.refs[v] for v in self.current)

    def open(self,t,key):
        require(type(t)is int and 0<=t<self.epochs and word(key),'wrong historical lookup')
        row=self.by.get(key,());j=bisect_right(row,t,key=lambda x:x[0])-1
        if j<0 or t>=row[j][1]:return None
        i=row[j][2];v=self.entry[i];rank=self.offset[i];f=self.forward
        while f.children[v]:
            left,right=f.children[v];child=left if t<f.high[left] else right
            rank+=self.edge[v,child];v=child
        require(v==t,'range route missed genuine release')
        q,h,path=self.native.at(self.current[t],rank)
        require((q,h)==(key,self.lives[i][3]),'wrong transposed temporal occurrence')
        return q,h,path

    def birth_open(self,key):
        require(self.births is not None,'this profile authenticates absence externally')
        at=bisect_left(self.keys,key);end=len(self.keys);cut=self.births.at(end)
        which=[at] if at<end and self.keys[at]==key else [j for j in (at-1,at) if 0<=j<end]
        return tuple((j,self.keys[j],self.by[self.keys[j]][0][0],tuple(inclusion_path(cut,j))) for j in which)


def check_birth(count,root,key,evidence):
    require(word(key) and type(count)is int and count>=0,'malformed static key catalogue')
    if not count:
        require(root==TreeHash.empty and not evidence,'different empty birth catalogue')
        return None
    for j,k,t,path in evidence:
        require(word(k) and type(t)is int and 0<=t<1<<64,'invalid public birth')
        verify_inclusion(count,j,birth_leaf(k,t),root,path)
    if len(evidence)==1:
        j,k,t,_=evidence[0]
        if k==key:return t
        require((j==0 and key<k) or (j==count-1 and k<key),'unbounded original key gap')
    else:
        require(len(evidence)==2,'missing or excessive birth-table guards')
        (i,a,_,_),(j,b,_,_)=evidence
        require(i+1==j and a<key<b,'incorrect original key neighbors')
    return None
