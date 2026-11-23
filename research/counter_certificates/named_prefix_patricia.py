"""Conventional immutable Patricia directories using a public prefix of each original mapper name."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct, pack, unpack_from

from balance_radix import Head
from ct_balance_log import route
from ct_semantic_index import key_bytes
from packed_digit_runs import require
import single_posting_merkle as native


LEXICAL = 65535
NAME_LIMIT = 1024
HEADER = Struct('>8sHQQQQBBB')


@dataclass(frozen=True, slots=True)
class Layout:
    prefix: int

    def __post_init__(self):
        require(type(self.prefix) is int and (self.prefix == LEXICAL or 0 <= self.prefix <= NAME_LIMIT), 'invalid prefix layout')

    @property
    def bits(self):
        return 8 * NAME_LIMIT if self.prefix == LEXICAL else 256 + 8 * self.prefix

    def address(self, name, full_route):
        require(key_bytes(name) and type(full_route) is int and 0 <= full_route < 1 << 256, 'invalid original name or route')
        if self.prefix == 0:
            return full_route
        if self.prefix == LEXICAL:
            # Original printable names contain no zero, so right-padding preserves strict lexical order and prefix termination.
            return int.from_bytes(name,'big') << (8 * (NAME_LIMIT-len(name)))
        part = name[:self.prefix]
        return (int.from_bytes(part,'big') << (256 + 8 * (self.prefix-len(part)))) | full_route

    def side(self, address, bit):
        return (address >> (self.bits-bit-1)) & 1

    def fork(self, bit, left, right):
        if self.prefix == 0:
            return native.fork_hash(bit, left, right)
        return sha256(b'BPfork01' + pack('>HH',self.prefix,bit) + left + right).digest()


@dataclass(frozen=True, slots=True)
class Node:
    split: int
    address: int
    digest: bytes
    left: int = 0
    right: int = 0
    key: int = 0
    head: Head | None = None


def varint(n):
    out = bytearray()
    while n >= 128:
        out.append(128 + n % 128); n >>= 7
    out.append(n)
    return out


class Archive:
    """Only the old root and the current release batch enter publication. Previously issued roots stay valid."""

    def __init__(self, layout):
        self.layout = layout; self.nodes = [None]; self.roots = [0]; self.branches = 0; self.leaves = 0
        self.names = {}; self.current = {}

    def put(self, node):
        self.nodes.append(node)
        if node.head is None: self.branches += 1
        else: self.leaves += 1
        return len(self.nodes)-1

    def root(self, epoch):
        ptr = self.roots[epoch]
        return self.nodes[ptr].digest if ptr else native.EMPTY

    def append(self, edits):
        """(original name, original authenticated 256-bit route, original head), distinct once per frame."""
        batch = []; births = {}; latest = {}
        for name, key, head in edits:
            require(type(head) is Head and key not in latest, 'duplicate or invalid input head')
            head.encode()
            old = self.names.get(key)
            if old is None:
                if name is None:
                    require(self.layout.prefix == 0 and type(key) is int and 0 <= key < 1 << 256,
                            'name preimage is required at a new nondefault Patricia address')
                    address = key
                else:
                    require(route(name) == key, 'public name does not open the original authenticated route')
                    address = self.layout.address(name,key)
                births[key] = (name,address)
            else:
                bound, address = old; previous = self.current[key]
                require(name == bound and head.last > previous.last and head.count > previous.count,
                        'changed original name or nonadvancing posting head')
            batch.append((address,key,head)); latest[key] = head
        batch.sort()
        keys = [a for a,_,_ in batch]
        require(all(a<b for a,b in zip(keys,keys[1:])), 'duplicate or colliding routes in one publication')
        width = self.layout.bits; stack = [(self.roots[-1],0,len(keys),None)]; result = []
        while stack:
            prior, start, end, join = stack.pop()
            if join is not None:
                right = result.pop(); left = result.pop(); a,b = self.nodes[left], self.nodes[right]
                result.append(self.put(Node(join,a.address,self.layout.fork(join,a.digest,b.digest),left,right)))
                continue
            if start == end:
                require(prior or not batch,'missing untouched Patricia subtree'); result.append(prior); continue
            old = self.nodes[prior]; lo = keys[start]; hi = keys[end-1]
            if old is not None:
                lo = min(lo,old.address); hi = max(hi,old.address)
            if lo == hi and (old is None or old.head is not None):
                address,key,head = batch[start]
                require(end == start+1 and (old is None or (old.key == key and old.head.last < head.last and old.head.count < head.count)),
                        'invalid append to a preexisting original key')
                result.append(self.put(Node(width,address,native.leaf(key,head).digest,key=key,head=head)))
                continue
            split = width-(lo^hi).bit_length()
            if old is not None: split = min(split,old.split)
            pivot = ((lo >> (width-split)) << (width-split)) + (1 << (width-1-split))
            cut = start if keys[start]>=pivot else end if keys[end-1]<pivot else bisect_left(keys,pivot,start,end)
            left = right = 0
            if old is not None:
                if split == old.split: left, right = old.left, old.right
                elif self.layout.side(old.address,split): right = prior
                else: left = prior
            stack.extend(((0,start,end,split),(right,cut,end,None),(left,start,cut,None)))
        require(len(result)==1,'incomplete native patch'); self.roots.append(result[0])
        self.names.update(births); self.current.update(latest)
        return self.root(len(self.roots)-1)

    def proof(self, epoch, name):
        return _proof(self.layout,self.roots[epoch],name,self.nodes.__getitem__,lambda ptr:self.nodes[ptr].digest)

    def packed(self, output=None):
        """Encode the directly addressable history (including all SHA outputs) with two fixed-width bands."""
        n = len(self.nodes)-1; keys = sorted({v.key for v in self.nodes[1:] if v.head is not None})
        ids = {k:i for i,k in enumerate(keys)}; pointer = max(1,(n.bit_length()+7)//8)
        key_width = max(1,((len(keys)-1).bit_length()+7)//8); bit_width = 1 if self.layout.prefix==0 else 2
        h = sha256(); size = 0
        def write(data):
            nonlocal size
            size += len(data); h.update(data)
            if output is not None: output.write(data)
        write(HEADER.pack(b'BPstore1',self.layout.prefix,len(keys),self.leaves,self.branches,len(self.roots),key_width,bit_width,pointer))
        for k in keys: write(k.to_bytes(32,'big'))
        transform = [0]*len(self.nodes); lower = 0; upper = self.leaves
        for i,v in enumerate(self.nodes[1:],1):
            if v.head is not None:
                lower += 1; transform[i] = lower
                write(ids[v.key].to_bytes(key_width,'big') + v.head.encode()[1:] + v.digest)
            else: upper+=1; transform[i]=upper
        for v in self.nodes[1:]:
            if v.head is None:
                write(v.split.to_bytes(bit_width,'big') + transform[v.left].to_bytes(pointer,'big') + transform[v.right].to_bytes(pointer,'big') + v.digest)
        for p in self.roots: write(transform[p].to_bytes(pointer,'big'))
        return dict(archive_bytes=size, archive_sha256=h.hexdigest(), root_pointer_bytes=pointer, distinct_hashes=len({v.digest for v in self.nodes[1:]}))


def _proof(layout, ptr, name, get, digest):
    key=route(name); addr=layout.address(name,key)
    if not ptr: return b'\0'
    path = bytearray(); last = -1; steps = 0
    while True:
        node = get(ptr)
        if node.head is not None:
            return b'\1' + node.key.to_bytes(32,'big') + node.head.encode()[1:] + pack('>H',steps) + path
        require(last < node.split < layout.bits,'damaged native traversal')
        if layout.side(addr,node.split): ptr, sibling = node.right, node.left
        else: ptr, sibling = node.left, node.right
        path.extend(bytes([node.split]) if layout.prefix==0 else varint(node.split-last-1))
        path.extend(digest(sibling)); steps += 1; last = node.split



class Packed:
    """Seek old roots, branch fields, occupant keys and opaque sibling hashes in the standalone fixed-band file."""
    def __init__(self,file,*,layout=None):
        self.file=file
        self.reads=0
        tag,prefix,keys,leaves,forks,epochs,kw,bw,pw=HEADER.unpack(self.read(0,HEADER.size))
        require(tag==b'BPstore1' and 0<epochs and 1<=kw<=8 and 1<=pw<=8 and bw==(1 if prefix==0 else 2),
                'invalid compact native history header')
        require(layout is None or layout.prefix==prefix,'archive uses a different routing format')
        self.layout=Layout(prefix) if layout is None else layout
        self.keys,self.leaves,self.forks,self.epochs=keys,leaves,forks,epochs
        self.kw,self.bw,self.pw=kw,bw,pw
        self.leaf_start=HEADER.size+32*keys;self.leaf_width=kw+48+32
        self.branch_start=self.leaf_start+leaves*self.leaf_width;self.branch_width=bw+2*pw+32
        self.root_start=self.branch_start+forks*self.branch_width
        self.file.seek(0,2);require(self.file.tell()==self.root_start+epochs*pw,'truncated named Patricia archive')

    def read(self,at,n):
        self.file.seek(at);data=self.file.read(n);require(len(data)==n,'truncated named Patricia field');self.reads+=1;return data

    def locate(self,ptr):
        require(1<=ptr<=self.leaves+self.forks,'bad named Patricia address')
        if ptr<=self.leaves:return self.leaf_start+(ptr-1)*self.leaf_width,self.leaf_width
        return self.branch_start+(ptr-self.leaves-1)*self.branch_width,self.branch_width

    def digest(self,ptr):
        if not ptr:return native.EMPTY
        at,n=self.locate(ptr);return self.read(at+n-32,32)

    def node(self,ptr):
        at,n=self.locate(ptr);data=self.read(at,n)
        if ptr<=self.leaves:
            key_id=int.from_bytes(data[:self.kw],'big');require(key_id<self.keys,'bad native occupant address')
            key=int.from_bytes(self.read(HEADER.size+32*key_id,32),'big')
            return Node(self.layout.bits,0,data[-32:],key=key,head=Head(*unpack_from('>QQ32s',data,self.kw)))
        bit=int.from_bytes(data[:self.bw],'big');left=int.from_bytes(data[self.bw:self.bw+self.pw],'big')
        right=int.from_bytes(data[self.bw+self.pw:-32],'big')
        require(bit<self.layout.bits and left and right,'invalid named Patricia branch links')
        return Node(bit,0,data[-32:],left,right)

    def ptr(self,epoch):
        require(type(epoch) is int and 0<=epoch<self.epochs,'out-of-range historical named root')
        return int.from_bytes(self.read(self.root_start+epoch*self.pw,self.pw),'big')

    def root(self,epoch):return self.digest(self.ptr(epoch))

    def proof(self,epoch,name):return _proof(self.layout,self.ptr(epoch),name,self.node,self.digest)


def verify(layout, root, name, packet):
    key = route(name); addr = layout.address(name,key)
    if packet == b'\0':
        require(root == native.EMPTY,'false empty native map'); return None
    require(type(packet) is bytes and len(packet)>=83 and packet[0]==1,'malformed native path')
    occupant = int.from_bytes(packet[1:33],'big'); head = Head(*unpack_from('>QQ32s',packet,33))
    count, = unpack_from('>H',packet,81); require(count<=layout.bits,'excess path depth')
    pos=83; last=-1; nodes=[]
    for _ in range(count):
        require(pos < len(packet),'missing Patricia split')
        if layout.prefix==0:
            bit=packet[pos]; pos+=1
        else:
            delta=shift=0; start=pos
            while True:
                require(pos<len(packet) and shift<=14,'bad split length'); value=packet[pos]; pos+=1
                delta |= (value&127)<<shift
                if value<128: break
                shift+=7
            require(packet[start:pos]==varint(delta),'noncanonical split length');bit=last+1+delta
        require(last<bit<layout.bits and pos+32<=len(packet),'incorrect native branch')
        nodes.append((bit,packet[pos:pos+32]));pos+=32;last=bit
    require(pos==len(packet),'unused native path data'); value=native.leaf(occupant,head).digest
    for bit,sibling in reversed(nodes):
        value = layout.fork(bit,sibling,value) if layout.side(addr,bit) else layout.fork(bit,value,sibling)
    require(value==root,'different original-name route or historical root')
    return head if key==occupant else None
