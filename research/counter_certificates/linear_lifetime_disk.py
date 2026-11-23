"""Open individual dated Merkle proofs without loading a global lifetime archive into memory."""

from os import fstat, pread
from struct import Struct

from ct_cold_disclosure import TreeHash
import external_prefix_caps as wire
from lifetime_transpose import EMPTY, birth_leaf, word
from linear_lifetime_archive import Microblock, dense_cutoff, paired, ref_of
from packed_digit_runs import require
from rank_page_cover import split_size

NUMBER = Struct('>Q')
PAIR = Struct('>QQ')
MAGIC = b'LHseek01'


class Writer:
    def __init__(self):
        self.data = bytearray(MAGIC)

    def vector(self, values):
        values = [wire.encode(v) for v in values]
        at = len(self.data)
        offset = at + (len(values)+1)*8
        for value in values:
            self.data.extend(NUMBER.pack(offset))
            offset += len(value)
        self.data.extend(NUMBER.pack(offset))
        for value in values:
            self.data.extend(value)
        return at,len(values)

    def part(self, encoded):
        nodes,rules,keys,roots = encoded
        entries = []
        versions = []
        for k,rs in sorted(keys):
            entries.append([k,len(versions),len(rs)])
            versions.extend(rs)
        return [self.vector(v) for v in (nodes,rules,entries,versions,roots)]

    def birth_index(self, births):
        nodes = []

        def tree(lo,n):
            if n == 1:
                digest = birth_leaf(*births[lo])
                entry = [digest]
            else:
                width = split_size(n)
                left = tree(lo,width)
                right = tree(lo+width,n-width)
                entry = [TreeHash.join(nodes[left][0],nodes[right][0]),left,right]
            nodes.append(entry)
            return len(nodes)-1

        root = tree(0,len(births)) if births else None
        return self.vector(births),self.vector(nodes),root


def pack_seekable(history):
    _,width,births,macro,blocks = history._archive
    out = Writer()
    born = out.birth_index(births)
    outer = out.part(macro)
    index = []
    for size,kept,pieces,roots in blocks:
        data = out.part(kept) if kept is not None else out.vector([pieces])
        index.append([size,kept is not None,data,out.vector(roots)])
    header = [width,len(history.roots),born,outer,out.vector(index)]
    record = wire.encode(header)
    out.data.extend(record)
    out.data.extend(NUMBER.pack(len(record)))
    return bytes(out.data)


class Disk:
    def __init__(self,file):
        self.fd = file.fileno()
        self.size = fstat(self.fd).st_size
        self.read_bytes = self.reads = 0
        require(self.take(0,8)==MAGIC,'invalid seekable lifetime archive')
        n = NUMBER.unpack(self.take(self.size-8,8))[0]
        require(n <= 1024,'oversized archive header')
        self.width,self.epochs,self.born,self.outer,self.blocks = wire.decode(self.take(self.size-n-8,n))

    def take(self, at, size):
        require(0<=at<=self.size and 0<=size<=self.size-at,'archive offset out of bounds')
        value = pread(self.fd,size,at)
        require(len(value)==size,'short archive read')
        self.reads += 1
        self.read_bytes += size
        return value

    def get(self, vector, i):
        at,count = vector
        require(type(i) is int and 0<=i<count,'archive ordinal out of range')
        lo,hi = PAIR.unpack(self.take(at+8*i,16))
        return wire.decode(self.take(lo,hi-lo))

    def search(self, vector, value, *, lo=0, count=None, right=False):
        hi = vector[1] if count is None else lo+count
        while lo < hi:
            mid = (lo+hi)//2
            candidate = self.get(vector,mid)[0]
            if candidate<value or (right and candidate==value):
                lo = mid+1
            else:
                hi = mid
        return lo

    def part_point(self, part, t, key):
        nodes,rules,entries,versions,roots = part
        at = self.search(entries,key)
        if at == entries[1]:
            return None
        candidate,first,count = self.get(entries,at)
        if candidate != key:
            return None
        j = self.search(versions,t,lo=first,count=count,right=True)-1
        if j < first:
            return None
        _,end,v,rank = self.get(versions,j)
        if t >= end:
            return None
        while True:
            rule = self.get(rules,v)
            if not rule:
                break
            cut,a,b,off_a,off_b = rule
            require(0<=a<v and 0<=b<v,'cyclic date derivation')
            if t<cut:
                v,rank = a,rank+off_a
            else:
                v,rank = b,rank+off_b
        i = self.get(roots,t)
        path = []
        while True:
            _,a,b = self.get(nodes,i)
            if type(a) is bytes:
                require(a==key and word(b),'wrong archived terminal')
                return key,b,tuple(reversed(path))
            require(0<a<i and 0<b<i,'cyclic native derivation')
            left = ref_of(self.get(nodes,a)[0])
            if rank < left.count:
                path.append((False,ref_of(self.get(nodes,b)[0])))
                i = a
            else:
                path.append((True,left))
                rank -= left.count
                i = b

    def at(self, t):
        require(type(t) is int and 0<=t<self.epochs,'unavailable historical release')
        i,offset = divmod(t,self.width)
        outside = ref_of(self.get(self.outer[0],self.get(self.outer[-1],i))[0])
        if self.width == 1 and self.blocks[1] == 0:
            return i,offset,1,False,None,outside,EMPTY
        size,dense,local,roots = self.get(self.blocks,i)
        inside = ref_of(self.get(roots,offset))
        return i,offset,size,dense,local,outside,inside

    def root(self, t):
        *_,outside,inside = self.at(t)
        return paired(outside,inside)

    def open(self, t, key):
        require(word(key),'invalid routed key')
        i,offset,size,dense,local,outside,inside = self.at(t)
        proof = self.part_point(self.outer,i,key)
        if proof:
            k,h,path = proof
            return (k,h,path+((False,inside),)) if inside.count else proof
        if not inside.count:
            return None
        if dense:
            proof = self.part_point(local,offset,key)
        else:
            pieces = self.get(local,0)
            require(len(pieces)<dense_cutoff(size),'oversized sparse block')
            # Only this date's already-pinned root is consulted by the reconstruction.
            honest_roots = [None]*size
            honest_roots[offset] = inside
            proof = Microblock(size,None,pieces,honest_roots).open(offset,key)
        if proof and outside.count:
            k,h,path = proof
            return k,h,path+((True,outside),)
        return proof

    def birth_open(self, key):
        entries,nodes,root = self.born
        n = entries[1]
        at = self.search(entries,key)
        ranks = [at] if at<n and self.get(entries,at)[0]==key else [j for j in (at-1,at) if 0<=j<n]
        result = []
        for j in ranks:
            width = n
            rank = j
            v = root
            path = []
            while width>1:
                _,a,b = self.get(nodes,v)
                require(0<=a<v and 0<=b<v,'invalid birth certificate tree')
                split = split_size(width)
                if rank<split:
                    path.append(self.get(nodes,b)[0])
                    v,width = a,split
                else:
                    path.append(self.get(nodes,a)[0])
                    v,rank,width = b,rank-split,width-split
            k,t = self.get(entries,j)
            result.append((j,k,t,tuple(reversed(path))))
        return tuple(result)


def pack_stable(history):
    """Serialize a conventional stable dictionary with the same record and birth-proof encodings."""
    out = Writer()
    by_key = {key:i for i,key in enumerate(history.keys)}
    born = out.birth_index([(k,history.by[k][0][0]) for k in history.keys])
    store = history.native
    nodes = []
    for i,ref in enumerate(store.refs):
        children = store.children[i]
        if children:
            left,right = children
            nodes.append([ref.wire(),left,right,by_key[history.maximum[left]]])
        elif i:
            nodes.append([ref.wire(),*store.objects[i]])
        else:
            nodes.append([ref.wire()])
    header = wire.encode([0,len(history.roots),born,out.vector(nodes),out.vector(history.current)])
    out.data.extend(header)
    out.data.extend(NUMBER.pack(len(header)))
    return bytes(out.data)


class StableDisk(Disk):
    def root(self,t):
        require(self.width==0 and 0<=t<self.epochs,'wrong archive type or date')
        return ref_of(self.get(self.outer,self.get(self.blocks,t))[0])

    def open(self,t,key):
        require(self.width==0 and word(key) and 0<=t<self.epochs,'wrong stable query')
        entries = self.born[0]
        rank = self.search(entries,key)
        if rank==entries[1]:
            return None
        actual,birth = self.get(entries,rank)
        if actual!=key or t<birth:
            return None
        i = self.get(self.blocks,t)
        path = []
        while True:
            item = self.get(self.outer,i)
            if len(item)==3:
                require(item[1]==key,'different stable key')
                return key,item[2],tuple(reversed(path))
            _,left,right,maximum = item
            require(0<left<i and 0<right<i,'invalid stable archive')
            if rank<=maximum:
                path.append((False,ref_of(self.get(self.outer,right)[0])))
                i = left
            else:
                path.append((True,ref_of(self.get(self.outer,left)[0])))
                i = right
