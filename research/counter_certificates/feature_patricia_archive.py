"""Signed-source key access through authenticated local bit tests and growing, full-hash fallback buckets."""

from collections import defaultdict
from dataclasses import replace
from hashlib import sha256
from struct import pack,unpack_from

from balance_radix import Head
from ct_balance_log import route
from mixed_name_patricia import field
from named_prefix_patricia import Archive,Node,Packed
from packed_digit_runs import require
import single_posting_merkle as native


class Tests:
    prefix = 65533

    def __init__(self,B):
        require(type(B) is int and 0<=B<=8192 and B%8==0,'invalid literal capacity')
        self.B,self.bits=B,B+256

    def address(self,name,key):
        return (field(name,self.B)<<256)|key

    def side(self,address,code):
        return (address>>(self.bits-code-1))&1

    def fork(self,code,left,right):
        if code>=self.B:
            return native.fork_hash(code-self.B,left,right)
        # Keep a genuine full-lexical or hash fork reusable across a layout change.
        return sha256(b'BPfork01'+pack('>HH',65535,code)+left+right).digest()


class HashBucket:
    bits,prefix=256,0
    def __init__(self,tests):
        self.tests=tests
    def fork(self,bit,left,right):
        return self.tests.fork(self.tests.B+bit,left,right)
    def side(self,address,bit):
        return (address>>(255-bit))&1


class LiteralBucket:
    prefix=65532
    def __init__(self,tests):
        self.tests=tests
        self.bits=tests.bits
    def address(self,name,key):
        return self.tests.address(name,key)
    def side(self,address,bit):
        return self.tests.side(address,bit)
    def fork(self,bit,left,right):
        return self.tests.fork(bit,left,right)


class Directory(Archive):
    """The training skeleton is writer state. A receiver holds only the method/bit cap and the issued native root."""
    def __init__(self,B,tree,*,fallback='hash'):
        super().__init__(Tests(B))
        self.tests=self.layout
        require(fallback in ('hash','literal'),'unknown admission policy')
        self.fallback = fallback
        self.shape=tree
        self.paths={}
        self.buckets={}
        self.bucket_maps={}
        self.parents={}
        self.sides={}
        self.fields={}
        self.top=None
        self.current_ptr={}
        if tree is None:
            self.top=0
            self.paths[0]=None
            return
        task=[(tree,-1,0)]
        serial=0
        while task:
            v,parent,side=task.pop()
            i=serial;serial+=1
            if parent<0:
                self.top=i
            else:
                self.parents[i]=parent
                self.sides[parent][side]=i
            if type(v) is int:
                self.paths[i]=v
            else:
                axis,bit,left,right=v
                require(axis in (0,1) and 0<=bit<(B if axis==0 else 256),'unknown local model test')
                self.fields[i]=bit+(B if axis else 0)
                self.sides[i]=[None,None]
                task.extend(((right,i,1),(left,i,0)))

    def which(self,address):
        i=self.top
        while i in self.fields:
            i=self.sides[i][self.tests.side(address,self.fields[i])]
        return i

    def append(self,edits):
        groups=defaultdict(list)
        new_keys=set()
        births,latest={},{}
        for name,key,head in edits:
            require(key not in new_keys and type(head) is Head,'duplicate or invalid original update')
            head.encode()
            new_keys.add(key)
            if key in self.names:
                oldname,i=self.names[key]
                require(oldname==name,'two names claim one original route')
                prior=self.current[key]
                require(head.count>prior.count and head.last>prior.last,'nonadvancing original posting')
            else:
                require(route(name)==key,'unbound original input name')
                i=self.which(self.tests.address(name,key))
                births[key]=name,i
            latest[key]=head
            groups[i].append((None if self.fallback=='hash' else name,key,head))
        affected=set()
        for i,rows in groups.items():
            if i not in self.buckets:
                self.buckets[i]=Archive(HashBucket(self.tests) if self.fallback=='hash' else LiteralBucket(self.tests))
                self.bucket_maps[i]=[0]
            bucket=self.buckets[i]
            mapped=self.bucket_maps[i]
            offset=len(bucket.nodes)
            bucket.append(rows)
            for n in bucket.nodes[offset:]:
                code=n.split+(self.tests.B if self.fallback=='hash' else 0)
                shape=n if n.head is not None else replace(n,split=code,left=mapped[n.left],right=mapped[n.right])
                mapped.append(self.put(shape))
            self.current_ptr[i]=mapped[bucket.roots[-1]]
            while i in self.parents:
                i=self.parents[i]
                if i in affected:break
                affected.add(i)
        # Preorder IDs decrease towards the root.
        for i in sorted(affected,reverse=True):
            a,b=(self.current_ptr.get(t,0) for t in self.sides[i])
            if not a or not b:
                self.current_ptr[i]=a or b
            else:
                code=self.fields[i]
                h=self.tests.fork(code,self.nodes[a].digest,self.nodes[b].digest)
                self.current_ptr[i]=self.put(Node(code,0,h,a,b))
        self.roots.append(self.current_ptr.get(self.top,0))
        self.names.update(births)
        self.current.update(latest)
        return self.root(len(self.roots)-1)

    def proof(self,epoch,name):
        return prove(self.tests,self.roots[epoch],name,self.nodes.__getitem__,lambda i:self.nodes[i].digest)


def prove(tests,ptr,name,node_at,digest):
    if not ptr:return b'\x00'
    addr=tests.address(name,route(name))
    path=bytearray()
    while True:
        v=node_at(ptr)
        if v.head is not None:
            return b'\x01'+v.key.to_bytes(32,'big')+v.head.encode()[1:]+path
        if tests.side(addr,v.split):
            ptr,sibling=v.right,v.left
        else:
            ptr,sibling=v.left,v.right
        path.extend(pack('>H',v.split)+digest(sibling))


class Disk(Packed):
    def __init__(self,file,B):
        super().__init__(file,layout=Tests(B))
    def proof(self,epoch,name):
        return prove(self.layout,self.ptr(epoch),name,self.node,self.digest)


def verify(tests,root,name,packet):
    k=route(name)
    if packet==b'\x00':
        require(root==native.EMPTY,'false empty routed state')
        return None
    require(type(packet) is bytes and len(packet)>=81 and packet[0]==1 and (len(packet)-81)%34==0,
            'wrong local-test point format')
    occupant=int.from_bytes(packet[1:33],'big')
    head=Head(*unpack_from('>QQ32s',packet,33))
    address=tests.address(name,k)
    state=native.leaf(occupant,head).digest
    seen=set()
    for pos in reversed(range(81,len(packet),34)):
        code,=unpack_from('>H',packet,pos)
        require(code<tests.bits and code not in seen,'impossible test on a genuine native path')
        seen.add(code)
        sibling=packet[pos+2:pos+34]
        state=(tests.fork(code,sibling,state) if tests.side(address,code) else tests.fork(code,state,sibling))
    require(state==root,'wrong predicates, historical root, or original occupant')
    return head if k==occupant else None


def combine(B,phases,versions):
    """Pack only native expressions needed by the issued roots across old and retrained layouts."""
    out=Archive(Tests(B))
    by_hash={}
    translations=[]
    for arc,axis in phases:
        ids=[0]
        for n in arc.nodes[1:]:
            if n.head is not None:
                new=replace(n,split=out.layout.bits,address=0)
            else:
                code=n.split+(B if axis=='hash' else 0)
                new=replace(n,split=code,address=0,left=ids[n.left],right=ids[n.right])
                assert out.layout.fork(code,out.nodes[new.left].digest,out.nodes[new.right].digest)==new.digest
            j=by_hash.get(new.digest)
            if j is None:
                j=out.put(new);by_hash[new.digest]=j
            else:
                require(out.nodes[j]==new,'nonunique native term')
            ids.append(j)
        translations.append(ids)
    roots=[translations[p][phases[p][0].roots[e]] for p,e in versions]
    used=set()
    stack=list(roots)
    while stack:
        j=stack.pop()
        if j and j not in used:
            used.add(j)
            v=out.nodes[j]
            if v.head is None:
                stack.extend((v.left,v.right))
    compact=Archive(out.layout)
    remap={0:0}
    for i in sorted(used):
        v=out.nodes[i]
        remap[i]=compact.put(v if v.head is not None else replace(v,left=remap[v.left],right=remap[v.right]))
    compact.roots=[remap[p] for p in roots]
    return compact


def skeleton_bytes(B,tree):
    from named_prefix_patricia import varint
    data = bytearray(b'DXtests1'+pack('>H',B))
    stack = [tree]
    while stack:
        v=stack.pop()
        if v is None or type(v) is int:
            data.append(0)
        else:
            axis,bit,a,b=v
            require(axis in (0,1) and 0<=bit<(B if not axis else 256),'invalid trained native test')
            data.extend(varint(1+bit+(B if axis else 0)))
            stack.extend((b,a))
    return bytes(data)


def skeleton_read(data):
    from compact_manifest_projection import natural
    from monotone_graph import Reader
    r=Reader(data)
    require(r.take(8)==b'DXtests1','different feature-test language')
    B=r.number(2);layout=Tests(B)
    stack=[]
    waiting=1
    while waiting:
        code=natural(r)
        waiting-=1
        if code:
            code-=1
            require(code<layout.bits,'out-of-range trained test')
            stack.append([int(code>=B),code-B if code>=B else code])
            waiting+=2
        else:
            current=0
            while stack and len(stack[-1])==3:
                current=(*stack.pop(),current)
            if stack:stack[-1].append(current)
            else:tree=current
    r.done()
    require(not stack,'missing trained subtree')
    return B,tree
