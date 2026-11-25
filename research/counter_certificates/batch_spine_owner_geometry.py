"""Recover typed historical owners from neighboring simultaneous changes and store only their aggregate words."""

from bisect import bisect_left
from functools import lru_cache

from batch_spine_hashes import BRANCH, LEAF, NIL, SPINE_EXIT, layout_for,column_shape,directory,join
from batch_spine_history import Token,table_tree
from packed_digit_runs import require
from vindex_dated_storage import _packed,_rank


def sections(history,stride=32,keep=None):
    _,bounds=layout_for(history.heads[-1].slots,history.profile)
    levels={h:j for j,h in enumerate(bounds)}
    seeds=[];values=bytearray();sizes=[];kinds=[0,0,0]
    flags=[]
    seen=set();previous=None;previous_epoch=None
    for e,s,mask in history.events:
        if previous_epoch==e:
            # Above this height the previous slot already owns the prefix.
            mask &= (1 << (previous^s).bit_length())-1
        count=0
        while mask:
            bit=mask&-mask;h=bit.bit_length()-1;mask-=bit
            key=(e,h,s>>h)
            require(key not in seen,"duplicate first owner")
            seen.add(key)
            t=history.tokens[history.owners[key]]
            kinds[t.kind]+=1
            if h:
                require(t.kind in (BRANCH,SPINE_EXIT),"invalid branch aggregate")
                seeds.append(levels[h]);count+=1
                retained=keep is None or history.owners[key] in keep
                flags.append(retained)
                if retained:values.extend(t.value)
        sizes.append(count)
        previous_epoch=e;previous=s
    require(len(seen)==len(history.owners),"some typed native owners have no first change")
    markers=bytearray((1+len(sizes)+len(seeds)+7)//8)
    prefix=0;samples=[]
    for i in range(len(sizes)+1):
        pos=i+prefix;markers[pos//8]|=1<<(pos%8)
        if i%stride==0 or i==len(sizes):samples.append(pos)
        if i<len(sizes):prefix+=sizes[i]
    fields=dict(markers=(bytes(markers),[len(sizes)+1,len(seeds)]),marker_samples=_packed(samples),
                owned_levels=_packed(seeds),values=(bytes(values),[]))
    if keep is not None:fields["kept"]=_rank(flags)
    return fields,kinds


class Geometry:
    def __init__(self,archive,stride):
        self.archive=archive
        self.stride=stride
        _,self.bounds=layout_for(archive.dictionary+1,archive.profile)
        self.indices={v:i for i,v in enumerate(self.bounds)}
        self.cache=[]
        self.in_progress=set()
        self.repairs=0
        for method in ("interval","extent","prefix_count"):
            f=lru_cache(maxsize=512)(getattr(self,"_"+method))
            setattr(self,method,f);self.cache.append(f)

    def close(self):
        for f in self.cache:f.cache_clear()

    def level(self,a,b):
        return self.bounds[bisect_left(self.bounds,(a^b).bit_length())]

    def _interval(self,e,z,g):
        a=self.archive
        start,stop=a.event_starts[e],a.event_starts[e+1]
        i=bisect_left(a.event_slots,g<<z,start,stop)
        j=bisect_left(a.event_slots,(g+1)<<z,i,stop)
        require(i<j,"batch prefix has no actual change")
        return i,j

    def _extent(self,e,h,g):
        low,high=self.interval(e,h,g)
        slots=self.archive.event_slots
        return low,high,slots[low],slots[high-1]

    def head(self,e):
        a=self.archive
        emitted=a.clock.previous(e,self.bounds[-1],0)
        require(emitted is not None,"missing sentinel publication")
        top=layout_for(a.slots[emitted],a.profile)[1][-1]
        return a.remember((top,0),emitted)

    def representative(self,e,z,g):
        a=self.archive
        owner=a.clock.previous(e,z,g)
        if owner is None:return None
        # Clocks can be asked about a binary prefix inside a mixed digit. Once
        # its true latest epoch is known, every hit shares its next native prefix.
        native=self.bounds[min(bisect_left(self.bounds,z),len(self.bounds)-1)]
        g=(g<<z)>>native
        z=native
        i,j,first,last=self.extent(owner,z,g)
        bottom=self.level(first,last)
        if bottom>=z:
            top=bottom
        else:
            begin,end=a.event_starts[owner],a.event_starts[owner+1]
            above=[]
            if i>begin:above.append(self.level(first,a.event_slots[i-1]))
            if j<end:above.append(self.level(last,a.event_slots[j]))
            top=(self.bounds[self.indices[min(above)]-1] if above else
                 layout_for(a.slots[owner],a.profile)[1][-1])
        return (top,first>>top),owner

    def _prefix_count(self,i):
        a=self.archive.meta
        at,size,count,aggregates=a.tables["markers"]
        require(0<=i<count,"invalid aggregate marker")
        bucket,inside=divmod(i,self.stride)
        start=a.number("marker_samples",bucket)
        if not inside:return start-i
        stop=a.number("marker_samples",bucket+1)
        off,shift=divmod(start,8)
        bits=int.from_bytes(a.take(at+off,stop//8-off+1),"little")>>shift
        for _ in range(inside):bits&=bits-1
        require(bits,"missing native aggregate delimiter")
        return start+(bits&-bits).bit_length()-1-i

    def aggregate(self,i,top):
        a=self.archive.meta
        lo,hi=self.prefix_count(i),self.prefix_count(i+1)
        end=hi;target=self.indices[top]
        while lo<hi:
            mid=(lo+hi)//2
            if a.number("owned_levels",mid)<target:lo=mid+1
            else:hi=mid
        require(lo<end and a.number("owned_levels",lo)==target,"missing typed aggregate at this change")
        return lo

    def implicit_aggregate(self,e,top,lo,hi,first):
        a=self.archive
        depth=0
        while top:
            bottom=self.level(first,a.event_slots[hi-1])
            depth+=1
            if bottom<top:
                top=bottom
            else:
                top=self.bounds[self.indices[top]-1]
                high=((first>>top)+1)<<top
                hi=bisect_left(a.event_slots,high,lo,hi)
        start=self.prefix_count(lo)
        require(depth>0 and start+depth<=self.prefix_count(lo+1),"invalid implied aggregate address")
        return start+depth-1

    def value(self,e,top,bottom,slot,index):
        a=self.archive
        if "kept" not in a.meta.tables:return a.meta.digest("values",index)
        rank=a.meta.rank("kept",index)
        if rank>(a.meta.rank("kept",index-1) if index else 0):return a.meta.digest("values",rank-1)
        key=e,top,slot>>top
        require(key not in self.in_progress,"noncausal aggregate restoration")
        self.in_progress.add(key)
        try:
            shape,_=layout_for(a.slots[e],a.profile)
            is_fork=top==bottom
            stop=self.indices[top]
            lo=stop-1 if is_fork else self.indices[bottom]
            roots=[]
            for z,b in shape[lo:stop]:
                p=slot>>(z+b)
                masked=None if is_fork else (slot>>z)&((1<<b)-1)
                vs=[]
                for c in range(1<<b):
                    child=None if c==masked else a.cell(e if is_fork else e-1,z,(p<<b)+c)
                    if child is not None:
                        (height,_),issued=child
                        require(issued<e or is_fork and issued==e and height<=z,
                                "invalid recursive historical reference")
                    vs.append(NIL if child is None else a.label(*child))
                roots.append(table_tree(vs)[1])
            self.repairs+=1
            return roots[0] if is_fork else directory(column_shape(len(roots)),roots,join)[0]
        finally:
            self.in_progress.remove(key)

    def token(self,handle,e):
        a=self.archive
        top,group=handle
        i,j,first,last=self.extent(e,top,group)
        if not top:
            require(j==i+1,"multiple changes for one literal in a publication")
            return Token(LEAF,e,0,0,first,a.state(e,first).digest())
        bottom=self.level(first,last)
        index=(self.aggregate(i,top) if "owned_levels" in a.meta.tables else self.implicit_aggregate(e,top,i,j,first))
        value=self.value(e,top,bottom,first,index)
        if bottom==top:
            return Token(BRANCH,e,top,self.bounds[self.indices[top]-1],group,value)
        require(bottom<top,"invalid unary-owner extent")
        # At the highest differing native digit the child is a fork, or a leaf at height zero.
        child=a.label((bottom,first>>bottom),e)
        return Token(SPINE_EXIT,e,top,bottom,first,value,child)
