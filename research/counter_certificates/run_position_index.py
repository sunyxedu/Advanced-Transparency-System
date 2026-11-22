"""A mutable route dictionary over immutable skew-binary histories of maximal original ordinal runs."""

from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from balance_radix import Head
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from compact_manifest_projection import natural
import joint_binary_map as joint
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
import rank_bulk_codec as bulk
import rank_envelope_batch as rank
import rank_inferred_batch as inferred
import single_posting_merkle as pat


RUN=sha256(b'RCleaf01').digest()
BAG=sha256(b'RCbag000').digest()


def interval(a,b):
    require(0<=a<=b<2**64-1,'invalid original raw run')
    return hist.Node(hist.Ref(a,b,b-a+1,RUN))


@dataclass(frozen=True,slots=True)
class Cell:
    rank:int
    node:hist.Node
    aggregate:hist.Node
    previous:object
    digest:bytes

    @classmethod
    def push(cls,rank,node,previous):
        aggregate=hist.Node.branch(previous.aggregate,node) if previous else node
        back=previous.digest if previous else BAG
        digest=sha256(b'RCcell01'+bytes([rank])+node.ref.encode()+aggregate.ref.encode()+back).digest()
        return cls(rank,node,aggregate,previous,digest)


@dataclass(frozen=True,slots=True)
class Key:
    bag:Cell|None
    tail:hist.Node

    def append(self,a,b):
        end=self.tail.ref.last
        require(end<a,'overlapping chronological ranges for a key')
        if a==end+1:
            return Key(self.bag,interval(self.tail.ref.first,b))
        prev=self.bag
        rank,node=0,self.tail
        if prev and prev.previous and prev.rank==prev.previous.rank:
            older=prev.previous
            rank=prev.rank+1
            node=hist.Node.branch(hist.Node.branch(older.node,prev.node),node)
            prev=older.previous
        return Key(Cell.push(rank,node,prev),interval(a,b))

    def finalize(self):
        aggregate=hist.Node.branch(self.bag.aggregate,self.tail) if self.bag else self.tail
        side=sha256(b'RClive01'+pack('>Q',self.tail.ref.first)+(self.bag.digest if self.bag else BAG)).digest()
        return aggregate,side,public_head(aggregate.ref,side)


def public_head(ref,side):
    return Head(ref.last+1,ref.count,sha256(b'RChead01'+ref.encode()+side).digest())


class Archive:
    def __init__(self):
        self.directory=joint.JointDirectory()
        self.directories=[None]
        self.keys={}
        self.versions={}
        self.count=0

    def publish(self,epoch,units):
        changes={}
        for route,normalized in units:
            v=self.keys.get(route)
            for a,b in normalized:
                self.count+=b-a+1
                v=Key(None,interval(a,b)) if v is None else v.append(a,b)
            self.keys[route]=v
            aggregate,side,head=v.finalize()
            changes[route]=head
            dates,values=self.versions.setdefault(route,([],[]))
            dates.append(epoch)
            values.append((aggregate,side))
        # A batch creates only outer Patricia nodes whose rooted subtree changes.
        ordered=sorted(changes)
        if ordered:
            leaves=[pat.leaf(k,changes[k]) for k in ordered]
            self.directory.node=joint.merge(self.directory.node,ordered,leaves,0,len(leaves))
        self.directories.append(self.directory.node)
        return self.count,self.directory.root

    def get(self,epoch,key):
        times,items=self.versions.get(key,((),()))
        j=bisect_right(times,epoch)-1
        return items[j] if j>=0 else None

    def directory_proof(self,epoch,names,*,derive_live=True):
        data=bytearray()
        order=sorted(names)
        def visit(node,qs):
            if node is None:
                data.append(0)
            elif not qs:
                data.extend(b'\1'+node.digest)
            elif type(node) is pat.Leaf:
                if node.key in qs:
                    aggregate,side=self.get(epoch,node.key)
                    dense=derive_live and aggregate.ref.count==aggregate.ref.last-aggregate.ref.first+1
                    data.extend(b'\2'+varint(qs.index(node.key))+bytes([int(not dense)]))
                    if not dense:data.extend(side)
                else:
                    data.extend(b'\3'+node.key.to_bytes(32,'big')+node.head.encode()[1:])
            else:
                data.extend((4,node.bit))
                left=[k for k in qs if not pat.direction(k,node.bit)]
                right=[k for k in qs if pat.direction(k,node.bit)]
                visit(node.left,left)
                visit(node.right,right)
        if order:visit(self.directories[epoch],order)
        return bytes(data)


def directory_read(expected,names,tape,derived=None,*,named=None):
    order=sorted(names)
    reader=Reader(tape)
    present={}
    def visit(qs,previous):
        t=reader.number(1)
        if t==0:
            require(previous<0,'empty internal Patricia child')
            return pat.EMPTY
        if not qs:
            require(t==1,'missing hidden authenticated sibling')
            return reader.take(32)
        if t==2:
            j=natural(reader)
            require(j<len(qs),'unknown matching route')
            key=qs[j]
            mode=reader.number(1)
            require(mode in (0,1),'unrecognized live-run commitment')
            side=reader.take(32) if mode else None
            present[key]=side
            if derived is None:return bytes(32)
            ref,=derived[key.to_bytes(32,'big')]
            if side is None:
                require(named is None and ref.count==ref.last-ref.first+1,'noncontiguous coordinate key omitted its stack')
                side=sha256(b'RClive01'+pack('>Q',ref.first)+BAG).digest()
            head=public_head(ref,side) if named is None else named(key,ref,side)
            return pat.leaf(key,head).digest
        if t==3:
            k=reader.number(32)
            require(k not in qs,'claimed absence for supplied native key')
            return pat.leaf(k,Head(reader.number(8),reader.number(8),reader.take(32))).digest
        require(t==4,'invalid route proof')
        bit=reader.number(1)
        require(previous<bit,'unordered route decisions')
        left=[k for k in qs if not pat.direction(k,bit)]
        right=[k for k in qs if pat.direction(k,bit)]
        return pat.fork_hash(bit,visit(left,bit),visit(right,bit))
    if order:
        actual=visit(order,-1)
        if derived is not None:require(actual==expected,'different coordinate source dictionary')
    reader.done()
    return present


def body(store,epoch,raw_tree,records,queries,pins):
    names=sorted(int.from_bytes(k,'big') for k in queries)
    directory=store.directory_proof(epoch,names)
    opened=set()
    forests={}
    wanted=set()
    for name in names:
        key=name.to_bytes(32,'big')
        saved=store.get(epoch,name)
        forest=forests[key]=[saved[0]] if saved else []
        pos=rank.batch_positions(forest,queries[key])
        wanted.update(pos)
        need=rank.Demand(queries[key],pos,pins)
        for root in forest:
            todo=[root]
            while todo:
                node=todo.pop()
                if need.uncertain(node.ref):
                    require(node.children is not None,'an unexpanded run has hidden positions')
                    opened.add((key,id(root),id(node)))
                    todo.extend(node.children)
    order=sorted(wanted)
    wire=bytearray(b'RCcoord1')
    n=raw_tree.n
    w=bulk.size(n)
    for k in sorted(forests):
        for root in forests[k]:
            todo=[root]
            while todo:
                node=todo.pop()
                if (k,id(root),id(node)) in opened:
                    wire.append(3)
                    left,right=node.children
                    todo.extend((right,left))
                else:
                    r=node.ref
                    wire.extend(bytes([{0:0,4:7,5:8,6:1}[bulk.layout(r)]])+bulk.fields(r,w))
                    if r.count>2 and r.count!=r.last-r.first+1:wire.extend(r.root)
    for p in order:
        record=records[p]
        wire.extend(pack('>I',len(record))+record)
    wire.append(int(bool(wanted)))
    rank._raw_packet(raw_tree,rank._params(n,pins),order,pins,wire)
    return [directory,bytes(wire)]


def read_body(expected,n,queries,pins,packet):
    names=sorted(int.from_bytes(k,'big') for k in queries)
    routes,proof=packet
    known=directory_read(expected,names,routes)
    forests={k:([None] if int.from_bytes(k,'big') in known else []) for k in queries}
    def bind(derived):
        directory_read(expected,names,routes,derived)
    # The original rank checker consumes ordinary NPJOIN descriptors. Recover public
    # singleton/interval roots and the unique two-disjoint-singleton root on this wire.
    r=Reader(proof)
    require(r.take(8)==b'RCcoord1','unapproved run projection format')
    w=bulk.size(n)
    expanded=bytearray(b'RBroots2')
    for k in sorted(forests):
        for _ in forests[k]:
            left=1
            while left:
                tag=r.number(1)
                expanded.append(tag)
                if tag==3:
                    left+=1
                    continue
                require(tag in (0,7,8,1),'invalid opaque run extent')
                at=r.at
                a,b,c=bulk.numbers(r,w,tag)
                expanded.extend(r.data[at:r.at])
                if tag in (0,7): h=RUN
                elif tag==8: h=hist.join(interval(a,a).ref,interval(b,b).ref).root
                else:h=r.take(32)
                expanded.extend(h)
                left-=1
    expanded.extend(r.data[r.at:])
    values,work=inferred.read(n,forests,queries,pins,bytes(expanded),bind_roots=bind)
    require(work['raw_openings']==len({p for rows in values.values() for p,_ in rows}),'original raw proof incomplete')
    return values,work
