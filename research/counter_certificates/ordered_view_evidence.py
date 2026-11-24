"""Serialize genuine Patricia and posting multiproofs whose mandatory expansions have ordered supports."""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass

from balance_radix import Head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from dual_native_cut import Expressions
from monotone_graph import Reader
from nested_binary_control import head
import nested_postings as post
import nested_terminal as terminal
from packed_digit_runs import require
import single_posting_merkle as pat
from term_interval_portfolio import Period


def split_at(key,bit):
    shift=255-bit
    return ((key>>(shift+1)) * 2+1)<<shift


class Names:
    def __init__(self,names):
        self.routes=sorted({route(k) for k in names})
        self.ids={k:i for i,k in enumerate(self.routes)}
        self.width=((len(self.routes)-1).bit_length()+7)//8 if self.routes else 0

    def label(self,k):
        if k in self.ids:
            return b'K'+self.ids[k].to_bytes(self.width,'big')
        return b'L'+k.to_bytes(32,'big')

    def read(self,r,tag):
        if tag==b'L':
            return r.number(32)
        require(tag==b'K','invalid native key label')
        i=r.number(self.width)
        require(i<len(self.routes),'unknown routed name')
        return self.routes[i]


class OrderedView:
    """Elementary windows are sorted by original routed key and are disjoint for each key."""
    def __init__(self,archive,epoch,segments,pool,names,*,coordinates=False,free_by_key=None,prune=True):
        self.tree=Expressions()
        self.segments=tuple(segments)
        keys=[route(k) for k,_,_ in segments]
        lows=[lo for _,lo,_ in segments]
        highs=[hi for _,_,hi in segments]
        require(keys==sorted(keys) and all(lo<hi for lo,hi in zip(lows,highs))
                and all(keys[i]!=keys[i-1] or highs[i-1]<=lows[i] for i in range(1,len(keys))),
                'elementary windows overlap or have a different ordering')
        edges=[0]
        for _,lo,hi in segments:
            edges.append(edges[-1]+(hi-lo if coordinates else 1))
        self.extent=edges[-1]
        size=archive.states[epoch].state.size
        self.periods={}
        self.bounds={}
        width=max(1,(size.bit_length()+7)//8)
        def num(x):
            return x.to_bytes(width,'big')
        def node(opaque,prefix,children,first,last,*,clip=None):
            i=self.tree.add(opaque,prefix,children)
            if first<last:
                a,b=edges[first],edges[last]
                if coordinates and clip is not None:
                    a+=max(0,clip.first-lows[first])
                    b-=max(0,highs[last-1]-(clip.last+1))
                first,last=a,b
                v=self.tree.nodes[i]
                require(v.expand_cost is not None,'required native expansion lacks its body')
                self.bounds[i]=(first,last)
                fee=v.expand_cost-v.closed
                if fee:
                    self.periods[i]=Period(first,last-1,fee)
            return i

        all_free=sorted(pool) if free_by_key is None else ()
        def posting(obj,begin,end,free):
            ref=obj.ref
            first=bisect_right(highs,ref.first,begin,end)
            last=bisect_right(lows,ref.last,begin,end)
            if ref.count==1:
                scalar=b'S'+num(ref.first)+ref.root
                full=b'P'+num(ref.first) if ref.first in pool else None
                # A singleton ref can itself be compared to the hash of its requested body.
                return node(scalar,full,(),0,0)
            scalar=b'R'+num(ref.first)+num(ref.last)+num(ref.count)+ref.root
            if prune and first==last:
                at=bisect_left(free,ref.first)
                if at==len(free) or free[at]>ref.last:
                    return node(scalar,None,(),0,0)
            left,right=obj.children
            kids=posting(left,begin,end,free),posting(right,begin,end,free)
            return node(scalar,b'F',kids,first,last,clip=ref)

        def directory(obj,begin,end):
            if obj is None:
                return node(None,b'E',(),begin,end)
            if prune and id(obj) not in reached:
                require(begin==end,'unvisited native directory demand')
                return node(b'H'+obj.digest,None,(),0,0)
            if isinstance(obj,pat.Branch):
                split=split_at(representatives[id(obj)],obj.bit)
                mid=bisect_left(keys,split,begin,end)
                kids=directory(obj.left,begin,mid),directory(obj.right,mid,end)
                return node(b'H'+obj.digest,b'F'+bytes([obj.bit]),kids,begin,end)
            key=obj.key
            a=bisect_left(keys,key,begin,end)
            b=bisect_right(keys,key,a,end)
            dates,versions=archive.versions[key]
            at=bisect_right(dates,size)-1
            require(at>=0,'missing authentic historical value')
            stored=versions[at]
            item=stored.item
            require(head(item)==obj.head and item.ref==stored.history.ref,'wrong original terminal')
            free=all_free if free_by_key is None else free_by_key.get(key,())
            historian=posting(stored.history,a,b,free)
            scalar=b'A'+num(obj.head.last)+num(obj.head.count)+obj.head.posting
            header=b'O' if item.inputs==1 else b'I'+num(item.inputs)+item.height.to_bytes(2,'big')+item.root
            # A publicly reconstructible singleton form can replace an opaque Head even on a negative lookup.
            leaf=node(scalar,header,(historian,),a,b)
            return node(b'H'+obj.digest,names.label(key),(leaf,),begin,end)

        root=archive.native[epoch]
        representatives={}
        reached=set()
        if root is not None and prune:
            for k in names.routes:
                v=root
                first_path=[]
                while isinstance(v,pat.Branch):
                    side=pat.direction(k,v.bit)
                    first_path.append((v,side))
                    v=v.right if side else v.left
                occupant=v.key
                for branch,side in first_path:
                    reached.add(id(branch))
                    representatives[id(branch)]=occupant
                    numeric=int(k>=split_at(occupant,branch.bit))
                    if numeric!=side:
                        v=branch.right if numeric else branch.left
                        tail=[]
                        while isinstance(v,pat.Branch):
                            tail.append(v)
                            v=v.right if numeric else v.left
                        for fork in tail:
                            reached.add(id(fork))
                            representatives[id(fork)]=v.key
                        break
                reached.add(id(v))
        else:
            def representative(v):
                if not isinstance(v,pat.Branch):
                    return v.key if v is not None else None
                key=representative(v.left)
                representative(v.right)
                representatives[id(v)]=key
                return key
            representative(root)
        self.root=directory(archive.native[epoch],0,len(keys))
        if keys:
            # Every use must transmit even the cheapest closed root; the directory frame has a four-byte length.
            self.periods['use']=Period(0,self.extent-1,4+self.tree.nodes[self.root].closed)

    def encode(self, selected):
        if not selected:
            return b''
        ids=sorted(selected)
        forced=set()
        for i,(a,b) in self.bounds.items():
            j=bisect_left(ids,a)
            if j<len(ids) and ids[j]<b:
                forced.add(i)
        return self.tree.emit(self.root,forced)

    def encode_ranges(self,ranges):
        if not ranges:
            return b''
        starts=[a for a,_ in ranges]
        ends=[b for _,b in ranges]
        forced=set()
        for i,(a,b) in self.bounds.items():
            j=bisect_right(ends,a)
            if j<len(starts) and starts[j]<b:
                forced.add(i)
        return self.tree.emit(self.root,forced)


@dataclass(slots=True)
class Decoded:
    digest: bytes
    # leaf is an actual routed key or None. For a visible branch sample is any revealed descendant.
    leaf: int | None = None
    sample: int | None = None
    bit: int | None = None
    children: tuple | None = None
    item: object = None
    postings: object = None
    empty: bool = False


def read_view_tree(view,names,rows,packet,segments,*,hashes=None):
    """Check all returned values against the original map digest and original nested posting tree."""
    hashes={} if hashes is None else hashes
    def raw_hash(pos):
        if pos not in hashes:
            hashes[pos]=TreeHash.leaf(rows[pos])
        return hashes[pos]
    r=Reader(packet)
    width=max(1,(view.size.bit_length()+7)//8)
    def posting():
        tag=r.take(1)
        if tag==b'F':
            left,right=posting(),posting()
            return post.Node(post.join(left.ref,right.ref),children=(left,right))
        pos=r.number(width)
        if tag==b'P':
            require(pos in rows,'missing raw body for a contracted occurrence')
            ref=post.atom(pos,raw_hash(pos))
        elif tag==b'S':
            ref=post.Ref(pos,pos,1,r.take(32))
        else:
            require(tag==b'R','invalid original posting proof')
            ref=post.Ref(pos,r.number(width),r.number(width),r.take(32))
        ref.encode()
        require(ref.last<view.size,'posting past licensed source')
        return post.Node(ref)

    def directory(parent=-1):
        tag=r.take(1)
        if tag==b'H':
            return Decoded(r.take(32))
        if tag==b'E':
            require(parent<0,'empty child of genuine branch')
            return Decoded(pat.EMPTY,empty=True)
        if tag==b'F':
            bit=r.number(1)
            require(bit>parent,'invalid native Patricia order')
            left,right=directory(bit),directory(bit)
            sample=left.sample if left.sample is not None else right.sample
            return Decoded(pat.fork_hash(bit,left.digest,right.digest),sample=sample,bit=bit,children=(left,right))
        key=names.read(r,tag)
        form=r.take(1)
        item=hist=None
        if form==b'A':
            value=Head(r.number(width),r.number(width),r.take(32))
        else:
            require(form in (b'I',b'O'),'invalid original terminal form')
            metadata=(r.number(width),r.number(2),r.take(32)) if form==b'I' else None
            hist=posting()
            item=(terminal.Item(metadata[0],metadata[1],hist.ref,metadata[2]) if metadata
                  else terminal.one(hist.ref))
            value=head(item)
        return Decoded(pat.leaf(key,value).digest,leaf=key,sample=key,item=item,postings=hist)
    root=directory()
    r.done()
    require(root.digest==view.mapping,'different original BI root')
    answers=[]
    for name,lo,hi in segments:
        require(type(lo) is int and type(hi) is int and 0<=lo<hi<=view.size,'window outside the selected source')
        k=route(name)
        d=root
        while d.children is not None:
            require(d.sample is not None,'missing key witness for a compressed native split')
            d=d.children[int(k>=split_at(d.sample,d.bit))]
        if d.empty or d.leaf is not None and d.leaf!=k:
            answers.append(())
            continue
        require(d.leaf==k and d.item is not None,'missing original terminal opening')
        stack=[d.postings]
        hits=[]
        while stack:
            n=stack.pop()
            v=n.ref
            if lo>v.last or hi<=v.first:
                continue
            if v.count==1:
                require(v.first in rows and post.atom(v.first,raw_hash(v.first))==v,
                        'unbound original returned record')
                hits.append((v.first,rows[v.first]))
            else:
                require(n.children is not None,'unresolved positions inside original window')
                l,rr=n.children
                stack.extend((rr,l))
        answers.append(tuple(hits))
    return answers


def read_view(view,names,rows,packet,segments,*,hashes=None):
    """Hash the exposed frontier and check disjoint chronological windows in native traversal order."""
    r=Reader(packet)
    width=max(1,(view.size.bit_length()+7)//8)
    hashes={} if hashes is None else hashes
    answers=[[] for _ in segments]
    wanted=[route(name) for name,_,_ in segments]
    for i,(_,lo,hi) in enumerate(segments):
        require(0<=lo<hi<=view.size and (i==0 or wanted[i-1]<wanted[i]
                or wanted[i-1]==wanted[i] and segments[i-1][2]<=lo),'unordered or invalid native intervals')
    cursor=0

    def raw_at(pos):
        require(pos in rows,'missing original source payload')
        if pos not in hashes:
            hashes[pos]=TreeHash.leaf(rows[pos])
        return hashes[pos]

    def posting(start,end):
        j=start
        pending=[]
        while True:
            op=r.take(1)
            if op==b'F':
                pending.append(None)
                continue
            pos=r.number(width)
            available=False
            if op==b'P':
                ref=post.atom(pos,raw_at(pos))
                available=True
            elif op==b'S':
                ref=post.Ref(pos,pos,1,r.take(32))
            else:
                require(op==b'R','invalid original posting token')
                ref=post.Ref(pos,r.number(width),r.number(width),r.take(32))
            ref.encode()
            require(ref.last<view.size,'original posting beyond native view')
            while j<end and segments[j][2]<=ref.first:
                j+=1
            if j<end and segments[j][1]<=ref.last:
                require(ref.count==1,'hidden original occurrences inside requested window')
                require(available or post.atom(pos,raw_at(pos))==ref,'unbound actual record')
                answers[j].append((pos,rows[pos]))
            while pending and pending[-1] is not None:
                ref=post.join(pending.pop(),ref)
            if not pending:
                return ref
            pending[-1]=ref

    def directory(parent,lower_bit,upper_bit):
        nonlocal cursor
        tag=r.take(1)
        if tag==b'H':
            return r.take(32)
        if tag==b'E':
            require(parent<0,'empty child of original Patricia branch')
            cursor=len(segments)
            return pat.EMPTY
        if tag==b'F':
            bit=r.number(1)
            require(bit>parent,'unordered original Patricia splits')
            left=directory(bit,lower_bit,bit)
            right=directory(bit,bit,upper_bit)
            return pat.fork_hash(bit,left,right)
        key=names.read(r,tag)
        lower=split_at(key,lower_bit) if lower_bit>=0 else 0
        upper=split_at(key,upper_bit) if upper_bit>=0 else 1<<256
        require(lower<=key<upper and (cursor==len(wanted) or wanted[cursor]>=lower),
                'required original name hidden before this terminal')
        # All names in this numerical basin terminate at this same authenticated occupant.
        while cursor<len(wanted) and wanted[cursor]<key:
            cursor+=1
        start=cursor
        while cursor<len(wanted) and wanted[cursor]==key:
            cursor+=1
        end=cursor
        while cursor<len(wanted) and wanted[cursor]<upper:
            cursor+=1
        op=r.take(1)
        if op==b'A':
            require(start==end,'required original posting head omitted')
            value=Head(r.number(width),r.number(width),r.take(32))
        else:
            require(op in (b'O',b'I'),'invalid native head encoding')
            meta=(r.number(width),r.number(2),r.take(32)) if op==b'I' else None
            ref=posting(start,end)
            item=terminal.Item(meta[0],meta[1],ref,meta[2]) if meta else terminal.one(ref)
            value=head(item)
        return pat.leaf(key,value).digest

    actual=directory(-1,-1,-1)
    r.done()
    require(actual==view.mapping and cursor==len(segments),'wrong native map root or hidden requested name')
    return [tuple(v) for v in answers]
