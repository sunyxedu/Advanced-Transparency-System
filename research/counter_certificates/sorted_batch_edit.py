"""Verify insertion into a source-bound sorted leaf sequence using two native ordered hash expressions."""

from bisect import bisect_left
from struct import pack

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from snapshot_hash_archive import occurrence
from vindex_history import digest, uint
from weighted_group_dictionary import branch


TAG = b"BEedit01"


def _batch(old, end, records):
    require(uint(old.size) and uint(old.count) and digest(old.digest) and uint(end) and old.size <= end
            and (old.count or old.digest == TreeHash.empty), "invalid sorted-edit endpoint")
    data, positions = [], {}
    for k,p,h in records:
        require(type(k) is int and 0 <= k < 1 << 256 and uint(p) and old.size <= p < end and digest(h)
                and positions.setdefault(p,h) == h, "invalid or inconsistent new original occurrence")
        data.append(((k,p),h))
    data.sort(key=lambda v:v[0])
    require(all(a[0] < b[0] for a,b in zip(data,data[1:])) and uint(old.count+len(data)),
            "duplicate or overflowing new original occurrence")
    return data


def _pack_ops(ops,bits):
    output=bytearray((len(ops)*bits+7)//8)
    for i,value in enumerate(ops):
        output[i*bits//8] |= value << (i*bits%8)
    return bytes(output)


def _ops(r,count,bits):
    data=r.take((count*bits+7)//8)
    used=(count*bits)%8
    require(not used or not data[-1]>>used,"noncanonical trailing opcode bits")
    mask=(1<<bits)-1
    return ((data[i*bits//8]>>(i*bits%8)) & mask for i in range(count))


def _join(stack):
    require(len(stack)>=2,"postfix sorted-edit join underflow")
    n2,h2=stack.pop()
    n1,h1=stack.pop()
    require(uint(n1+n2),"sorted-edit subtree cardinality overflow")
    stack.append((n1+n2,branch(n1,h1,n2,h2)))


def _result(stack,count):
    if not count:
        require(not stack,"unexpected nonempty sorted-edit stack")
        return 0,TreeHash.empty
    require(len(stack)==1 and stack[0][0]==count,"sorted-edit program did not construct the required tree")
    return stack[0]


def verify(old_head,new_raw_size,fresh,wire):
    """Return (new posting count, new digest) after checking complete sorted insertion against the old head."""
    incoming=_batch(old_head,new_raw_size,fresh)
    if not incoming:
        require(type(wire) is bytes and not wire,"unexpected zero-edit proof")
        return old_head.count,old_head.digest
    r=Reader(wire)
    require(r.take(8)==TAG,"wrong sorted-edit protocol")
    m=r.number(4)
    require(m<=old_head.count and m<=(len(wire)-r.at)//41,"impossible old sorted fragment count")
    bound=[]
    past_key=None
    for _ in range(m):
        tag=r.number(1)
        if tag==0:
            n,h=r.number(8),r.take(32)
            require(n>0,"empty opaque sorted fragment")
            bound.append(((n,h),None))
        else:
            require(tag==1,"invalid sorted fragment type")
            k,p,h=r.number(32),r.number(8),r.take(32)
            key=k,p
            require(p<old_head.size and (past_key is None or past_key<key),"invalid old ordered guard")
            bound.append(((1,occurrence(k,p,h)),key))
            past_key=key
    stack=[]
    old_at=0
    for op in _ops(r,max(0,2*m-1),1):
        if op:
            _join(stack)
        else:
            require(old_at<m,"repeated old occurrence fragment")
            stack.append(bound[old_at][0])
            old_at+=1
    require(old_at==m and _result(stack,old_head.count)==(old_head.count,old_head.digest),
            "old native sorted root mismatch")
    stack=[]
    old_at=new_at=0
    for op in _ops(r,2*(m+len(incoming))-1,2):
        if op==2:
            _join(stack)
        elif op==0:
            require(old_at<m,"repeated old fragment in new tree")
            stack.append(bound[old_at][0])
            old_at+=1
        else:
            require(op==1 and new_at<len(incoming),"invalid or repeated fresh occurrence")
            key,h=incoming[new_at]
            if old_at:
                left=bound[old_at-1][1]
                require(left is not None and left<key,"missing or wrong left original neighbor")
            if old_at<m:
                right=bound[old_at][1]
                require(right is not None and key<right,"missing or wrong right original neighbor")
            stack.append((1,occurrence(*key,h)))
            new_at+=1
    r.done()
    require(old_at==m and new_at==len(incoming),"omitted old or fresh occurrence")
    return _result(stack,old_head.count+len(incoming))


def _old_ranks(snapshot,keys):
    """Locate all old insertion gaps in one multisearch. The snapshot supplies authenticated subtree counts."""
    ranks=[0]*len(keys)
    if not keys or not snapshot.head.count:
        return ranks
    todo=[(snapshot.head.page,0,0,len(keys))]
    while todo:
        pid,base,lo,hi=todo.pop()
        page=snapshot.page(pid)
        if not page.level:
            for i in range(lo,hi):
                ranks[i]=base+bisect_left(page.slots,keys[i])
            continue
        begin=lo
        for j,child in enumerate(page.slots):
            end=bisect_left(keys,page.separators[j],begin,hi) if j<len(page.separators) else hi
            if begin<end:
                todo.append((child,base,begin,end))
            if end==hi:
                break
            base+=snapshot.summary(child)[0]
            begin=end
    return ranks


def _guard_ranks(gaps,count):
    guards=[]
    for gap in gaps:
        for rank in (gap-1,gap):
            if 0<=rank<count and (not guards or rank>guards[-1]):
                guards.append(rank)
    return guards


class _Walk:
    """Only visit native branches actually split in the two common cuts."""
    def __init__(self,snapshot,join_code):
        self.snapshot=snapshot
        self.join_code=join_code
        self.stack=[]
        self.program=[]
        if snapshot.head.count:
            root=snapshot.head.page
            self.stack.append(self.cell(root,0,len(snapshot.page(root).slots)))

    def cell(self,pid,at,count):
        while count==1:
            page=self.snapshot.page(pid)
            if not page.level:
                break
            pid=page.slots[at]
            at,count=0,len(self.snapshot.page(pid).slots)
        return pid,at,count

    def front(self):
        while self.stack and self.stack[-1] is None:
            self.stack.pop()
            self.program.append(self.join_code)
        return self.stack[-1] if self.stack else None

    def ref(self):
        cell=self.front()
        require(cell is not None,"native sorted tree ended early")
        return self.snapshot.summary(*cell)

    def split(self):
        cell=self.front()
        require(cell is not None and cell[2]>1,"cannot split a native sorted singleton")
        self.stack.pop()
        pid,at,count=cell
        split=split_size(count)
        self.stack.extend((None,self.cell(pid,at+split,count-split),self.cell(pid,at,split)))

    def singleton(self):
        while self.front() and self.front()[2]>1:
            self.split()
        cell=self.front()
        require(cell is not None,"missing sorted native leaf")
        pid,at,_=cell
        key=self.snapshot.page(pid).slots[at]
        return key,self.snapshot.archive.raw_hashes[key[1]]

    def take(self,code):
        require(self.front() is not None,"native sorted tree ended early")
        self.stack.pop()
        self.program.append(code)


def generate(old_snap,new_snap,fresh,*,disclose_all=False):
    """Build the coarsest physically common guarded cut of the two actual native B+ roots."""
    incoming=_batch(old_snap.head,new_snap.head.size,fresh)
    count=old_snap.head.count
    require(new_snap.head.count==count+len(incoming),"different new native posting count")
    if not incoming:
        require(new_snap.head.digest==old_snap.head.digest,"an empty edit changed the native root")
        return b""
    old,new=_Walk(old_snap,1),_Walk(new_snap,2)
    keys=[key for key,_ in incoming]
    gaps=_old_ranks(old_snap,keys)
    guards=range(count) if disclose_all else _guard_ranks(gaps,count)
    terms=bytearray()
    i=j=guard=m=0
    while i<count or j<len(incoming):
        if j<len(incoming) and gaps[j]==i:
            require(new.singleton()==incoming[j],"fresh occurrence disagrees with the new native source")
            new.take(1)
            j+=1
            continue
        require(i<count,"out-of-order or inaccessible fresh native occurrence")
        if guard<len(guards) and i==guards[guard]:
            key,h=old.singleton()
            require(new.singleton()==(key,h),"old guard changed in the new native source")
            terms.extend(b"\1"+key[0].to_bytes(32,"big")+pack(">Q",key[1])+h)
            used=1
            guard+=1
        else:
            limit=min(guards[guard] if guard<len(guards) else count,gaps[j] if j<len(gaps) else count)-i
            left,right=old.ref(),new.ref()
            if left[0]>limit or left[0]>right[0]:
                old.split()
                continue
            if right[0]>limit or right[0]>left[0]:
                new.split()
                continue
            if left!=right:
                old.split()
                new.split()
                continue
            used=left[0]
            terms.extend(b"\0"+pack(">Q",used)+left[1])
        old.take(0)
        new.take(0)
        i+=used
        m+=1
    require(old.front() is None and new.front() is None and guard==len(guards) and m<1<<32,
            "incomplete shared old/new native frontier")
    return TAG+pack(">I",m)+terms+_pack_ops(old.program,1)+_pack_ops(new.program,2)
