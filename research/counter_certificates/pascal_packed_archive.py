"""Persistent ordered native roots from a packed-memory array and a fixed per-phase slot tree."""

from bisect import bisect_left
from dataclasses import dataclass

from adjacent_guard_capacity import build as adjacent_tree
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from pascal_range_index import parameters,split_count
from rank_page_cover import split_size
from snapshot_hash_archive import Head,Page,Snapshot,occurrence
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True,eq=False)
class Native:
    count:int
    digest:bytes
    first:tuple
    last:tuple
    left:object=None
    right:object=None


@dataclass(slots=True)
class SlotTree:
    first:int
    stop:int
    left:object=None
    right:object=None
    value:object=None


def _parent(a,b):
    return SlotTree(a.first,b.stop,a,b)


def _range_slots(start,n,a,b):
    if n==1:
        return SlotTree(start,start+1)
    m=split_count(a,b,n)
    return _parent(_range_slots(start,m,a-1,b),_range_slots(start+m,n-m,a,b-1))


def _range_master(n,groups):
    regions=min(n,groups)
    def visit(first,count):
        if count==1:
            start=first*n//regions
            width=(first+1)*n//regions-start
            return _range_slots(start,width,*parameters(width))
        left=split_size(count)
        return _parent(visit(first,left),visit(first+left,count-left))
    return visit(0,regions)


class PackedArchive:
    """Keep exact original tuples in sorted order; coalesce all physical moves until issuance."""
    def __init__(self,mode='range',*,groups=1):
        require(mode in ('range','adjacent') and type(groups) is int and groups>=1
                and (mode=='range' or groups==1),'invalid packed native layout')
        self.mode,self.groups=mode,groups
        self.raw_hashes={}
        self.heads=[Head(0,0,TreeHash.empty,None)]
        self.work=[]
        self._shape(16)

    def _shape(self,capacity):
        self.capacity=capacity
        # Integer rounding during uniform redistribution costs at most one entry per block.
        target=8*capacity.bit_length()
        self.width=min(capacity,1<<(target-1).bit_length())
        self.blocks=capacity//self.width
        self.cells=[None]*capacity
        self.counts=[0]*(2*self.blocks)
        self.ends=[None]*(2*self.blocks)
        self.geometry=self._slot_geometry(capacity)

    def _slot_geometry(self,capacity):
        if self.mode=='range':
            return _range_master(capacity,self.groups)
        return adjacent_tree([SlotTree(i,i+1) for i in range(self.blocks)],_parent)

    def _directory(self,first,stop):
        base=self.blocks
        for i in range(first,stop):
            local=self.cells[i*self.width:(i+1)*self.width]
            live=[v for v in local if v is not None]
            self.counts[base+i]=len(live)
            self.ends[base+i]=live[-1].last if live else None
        first+=base
        stop+=base
        while first>1:
            first//=2
            stop=(stop+1)//2
            for p in range(first,stop):
                self.counts[p]=self.counts[2*p]+self.counts[2*p+1]
                self.ends[p]=self.ends[2*p+1] or self.ends[2*p]

    def _locate(self,key):
        p=1
        while p<self.blocks:
            fence=self.ends[2*p]
            p=2*p if fence is not None and key<=fence else 2*p+1
        return p-self.blocks

    def _insert(self,value,dirty,stat):
        key=value.first
        if (self.counts[1]+1)*4>3*self.capacity:
            live=[v for v in self.cells if v is not None]
            self._shape(self.capacity*2)
            dirty.clear()
            left,right=0,self.capacity
            stat['resizes']+=1
        else:
            block=self._locate(key)
            p=self.blocks+block
            level=0
            depth=self.blocks.bit_length()-1
            while depth and (self.counts[p]+1)*(4*depth)>(self.width<<level)*(4*depth-level):
                p//=2
                level+=1
            span=1<<level
            first=(block//span)*span
            left,right=first*self.width,(first+span)*self.width
            live=[v for v in self.cells[left:right] if v is not None]
        i=bisect_left(live,key,key=lambda entry:entry.first)
        require(i==len(live) or live[i].first!=key,'duplicate sorted native occurrence')
        live.insert(i,value)
        n=len(live)
        length=right-left
        self.cells[left:right]=[None]*length
        for j,v in enumerate(live):
            self.cells[left+(2*j+1)*length//(2*n)]=v
        self._directory(left//self.width,right//self.width)
        dirty.append((left,right))
        stat['scanned_slots']+=length
        stat['placed_rows']+=n

    def _join(self,left,right,stat):
        if left is None or right is None:
            return left or right
        stat['internal_hashes']+=1
        return Native(left.count+right.count,branch(left.count,left.digest,right.count,right.digest),
                      left.first,right.last,left,right)

    def _block(self,i,stat):
        rows=[v for v in self.cells[i*self.width:(i+1)*self.width] if v is not None]
        join=lambda a,b:self._join(a,b,stat)
        if len(rows)<3:
            return join(rows[0] if rows else None,rows[1] if len(rows)==2 else None)
        # Neighbors in different blocks use at most two internal hashes in each endpoint block.
        return join(rows[0],join(adjacent_tree(rows[1:-1],join),rows[-1]))

    def _refresh(self,dirty,stat):
        if not dirty:
            return
        scale=self.width if self.mode=='adjacent' else 1
        windows=[]
        for a,b in sorted(dirty):
            a,b=a//scale,b//scale
            if windows and a<=windows[-1][1]:
                windows[-1]=(windows[-1][0],max(windows[-1][1],b))
            else:
                windows.append((a,b))
        stat['disjoint_windows']=len(windows)
        stat['refreshed_slots']=sum((b-a)*scale for a,b in windows)
        at=0
        def visit(cell):
            nonlocal at
            while at<len(windows) and windows[at][1]<=cell.first:
                at+=1
            if at==len(windows) or windows[at][0]>=cell.stop:
                return
            if cell.left is None:
                cell.value=self.cells[cell.first] if self.mode=='range' else self._block(cell.first,stat)
                return
            l,r=cell.left,cell.right
            a,b=l.value,r.value
            visit(l)
            visit(r)
            if a is not l.value or b is not r.value:
                cell.value=self._join(l.value,r.value,stat)
        visit(self.geometry)

    def publish(self,size,records):
        prior=self.heads[-1]
        require(uint(size) and size>prior.size,'non-increasing original source size')
        rows=[]
        by_pos={}
        for k,p,h in records:
            require(type(k) is int and 0<=k<1<<256 and uint(p) and prior.size<=p<size and
                    digest(h) and by_pos.setdefault(p,h)==h,'invalid original occurrence')
            rows.append(((k,p),h))
        rows.sort()
        require(uint(prior.count+len(rows)) and all(a[0]<b[0] for a,b in zip(rows,rows[1:])),
                'duplicate or overflowing original occurrences')
        self.raw_hashes.update(by_pos)
        dirty=[]
        stat=dict(scanned_slots=0,placed_rows=0,resizes=0,internal_hashes=0,disjoint_windows=0,
                  refreshed_slots=0,occurrences=len(rows))
        for (k,p),h in rows:
            self._insert(Native(1,occurrence(k,p,h),(k,p),(k,p)),dirty,stat)
        self._refresh(dirty,stat)
        node=self.geometry.value
        count=node.count if node else 0
        require(count==prior.count+len(rows),'invalid issued native count')
        head=Head(size,count,node.digest if node else TreeHash.empty,node)
        self.heads.append(head)
        stat.update(capacity=self.capacity,block_width=self.width,blocks=self.blocks,groups=self.groups)
        self.work.append(stat)
        return head

    def snapshot(self,epoch):
        require(uint(epoch) and epoch<len(self.heads),'unknown packed native release')
        return PackedView(self,self.heads[epoch])


class PackedView:
    """Present the exact persistent binary expression to the existing BH query and edit verifiers."""
    def __init__(self,archive,head):
        self.archive,self.head=archive,head

    @staticmethod
    def page(node):
        if node.left is None:
            return Page(0,(node.first,))
        return Page(1,(node.left,node.right),(node.right.first,))

    @staticmethod
    def summary(node,a=0,n=None):
        if n==1 and node.left is not None:
            node=(node.left,node.right)[a]
        return node.count,node.digest

    def prove(self,queries,records,*,positive_only=False):
        return Snapshot.prove(self,queries,records,positive_only=positive_only)

    def neighbors(self,key):
        if not self.head.count:
            return None,None
        return Snapshot.neighbors(self,key)

    def _members(self,lo,hi):
        if self.head.count:
            yield from Snapshot._members(self,lo,hi)

    def _key_cut(self,keys):
        return Snapshot._key_cut(self,keys)
