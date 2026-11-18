"""Witness generation for batched, exact VIndex transitions with authenticated per-key counts."""

from dataclasses import dataclass, replace
from hashlib import sha256
import struct

from ct_cold_disclosure import TreeHash
from ct_semantic_index import (MAPPER, Patricia, SourceIndex, bit, bound_leaf, fork_hash, key_bytes,
                               read_payload_rows, value_hash, verified_journal, verify_key)
from rfc_catalog_query import verify_consistency
from vindex_history import digest, uint
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import leaf


def sealed(count, root):
    return sha256(b'\x03'+count.to_bytes(8,'big')+root).digest()


@dataclass(frozen=True)
class State:
    size: int
    raw: bytes
    native: bytes
    counted: bytes

    def encode(self):
        return struct.pack('>Q',self.size)+self.raw+self.native+self.counted

    @classmethod
    def decode(cls,data):
        require(type(data) is bytes and len(data)==104,'wrong epoch state length')
        return cls(int.from_bytes(data[:8],'big'),data[8:40],data[40:72],data[72:104])


GENESIS=State(0,TreeHash.empty,TreeHash.empty,TreeHash.empty)
KEEP, INSERT, UPDATE=range(3)


@dataclass(frozen=True, slots=True, eq=False)
class Item:
    key: bytes
    count: int
    value: bytes
    bound: bytes
    roots: tuple

    @property
    def minimum(self):
        return self.key

    @property
    def maximum(self):
        return self.key

    @property
    def leaves(self):
        return 1


@dataclass(frozen=True, slots=True, eq=False)
class Branch:
    split: int
    left: object
    right: object
    roots: tuple
    minimum: bytes
    maximum: bytes
    leaves: int


def item(key,count,native,bound):
    return Item(key,count,native,bound,(value_hash(key,native),value_hash(key,sealed(count,bound))))


def branch(split,left,right):
    return Branch(split,left,right,tuple(fork_hash(split,l,r) for l,r in zip(left.roots,right.roots)),
                  left.minimum,right.maximum,left.leaves+right.leaves)


def different(a,b):
    for i,(x,y) in enumerate(zip(a,b)):
        if x!=y:
            return 8*i+8-(x^y).bit_length()
    require(len(a)<len(b),'duplicate or unordered Patricia atoms')
    return 8*len(a)+8-b[len(a)].bit_length()


def peaks(tree):
    return tuple(p for p in reversed(tree.peaks) if p is not None)


def collect_cut(root, keys):
    if root is None or not keys:
        return [],[]
    # If every old leaf can be exposed at cost at most the batch cardinality,
    # walk it once. Sparse batches take the union of their old search routes.
    all_open=len(keys)>=root.leaves
    opened=set()
    if not all_open:
        for key in keys:
            node=root
            while isinstance(node,Branch):
                opened.add(node)
                node=node.right if bit(key,node.split) else node.left
            opened.add(node)
    work=[root]
    pieces,splits=[],[]
    while work:
        node=work.pop()
        if type(node) is int:
            splits.append(node)
        elif not all_open and node not in opened:
            pieces.append((node,False))
        elif isinstance(node,Item):
            pieces.append((node,True))
        else:
            work.extend((node.right,node.split,node.left))
    require(len(splits)+1==len(pieces),'invalid old tree cut')
    return pieces,splits


def put32(tape,value):
    tape.extend(struct.pack('<I',value))


class Archive:
    def __init__(self,policy=MAPPER):
        require(digest(policy),'invalid configured mapper identity')
        self.policy=policy
        self.raw=Directory(TreeHash,True)
        self.lists={}
        self.map=None
        self.state=GENESIS

    def prepare(self, records, labels, journal=None):
        """Append an honest batch and return witness bytes, public endpoints, and cut sizes."""
        require(len(records)==len(labels) and 0<len(records)<=1<<20,'invalid epoch batch')
        old=self.state
        for raw,keys in zip(records,labels):
            require(type(raw) is bytes and len(raw)<=4*1024*1024-12 and all(key_bytes(k) for k in keys),
                    'invalid raw record or canonical key')
        incoming={}
        if journal is None:
            local=SourceIndex(records,labels).anchor()
            journal=b'CTVX0001'+self.policy+local.size.to_bytes(8,'big')+local.raw+local.native+local.payload
        require(type(journal) is bytes and len(journal)==144 and journal[:40]==b'CTVX0001'+self.policy
                and int.from_bytes(journal[40:48],'big')==len(records), 'local mapper journal')
        tape=bytearray(b'CTVW0002'+old.encode()+journal+b''.join(peaks(self.raw)))
        for p,(raw,keys) in enumerate(zip(records,labels),old.size):
            h=TreeHash.leaf(raw)
            tape.extend(h)
            self.raw.append_leaf(h)
            for k in set(keys):
                incoming.setdefault(k,[]).append((p,h))
        keys=sorted(incoming)
        put32(tape,len(keys))
        for key in keys:
            put32(tape,len(key))
            tape.extend(key)
            put32(tape,len(incoming[key]))
            for p,_ in incoming[key]:
                put32(tape,p-old.size)
        atoms,splits=collect_cut(self.map,keys)
        put32(tape,len(atoms))
        for i,(node,shown) in enumerate(atoms):
            if i:
                put32(tape,splits[i-1])
            tape.append(int(shown))
            if shown:
                put32(tape,len(node.key))
                tape.extend(node.key)
                tape.extend(node.count.to_bytes(8,'big')+node.value+node.bound)
            else:
                tape.extend(node.roots[0]+node.roots[1])
        stack=[]
        current=None
        old_at=new_at=0
        updates=0
        while old_at<len(atoms) or new_at<len(keys):
            prior,shown=atoms[old_at] if old_at<len(atoms) else (None,False)
            k=keys[new_at] if new_at<len(keys) else None
            if k is not None and (prior is None or k<prior.minimum):
                action=INSERT
            elif k is not None and shown and k==prior.key:
                action=UPDATE
            else:
                require(k is None or prior.maximum<k,'a touched key was hidden in the old cut')
                action=KEEP
            tape.append(action)
            if action==KEEP:
                node=prior
                old_at+=1
            else:
                if action==UPDATE:
                    normal,companion=self.lists[k]
                    tape.extend(b''.join(peaks(normal))+b''.join(peaks(companion)))
                    old_at+=1
                else:
                    normal,companion=Directory(TreeHash,True),Directory(TreeHash,True)
                    self.lists[k]=(normal,companion)
                for p,h in incoming[k]:
                    normal.append_leaf(leaf(p))
                    companion.append_leaf(bound_leaf(p,h))
                node=item(k,normal.count,normal.root(),companion.root())
                updates+=1
                new_at+=1
            if current is not None:
                depth=different(current.maximum,node.minimum)
                while stack and stack[-1][0]>depth:
                    d,left=stack.pop()
                    current=branch(d,left,current)
                require(not stack or stack[-1][0]<depth,'noncanonical adjacent splits')
                stack.append((depth,current))
            current=node
        if keys:
            while stack:
                depth,left=stack.pop()
                current=branch(depth,left,current)
            self.map=current
        roots=self.map.roots if self.map is not None else (TreeHash.empty,TreeHash.empty)
        self.state=State(self.raw.count,self.raw.root(),*roots)
        return bytes(tape),old,self.state,dict(atoms=len(atoms),old_splits=len(splits),touched=updates)

def verify_steps(host, image, receipts, expected_policy=MAPPER):
    running=GENESIS
    for path in receipts:
        journal=verified_journal(host,image,path)
        require(len(journal)==248 and journal[:40]==b'CTSTEP02'+expected_policy, 'unexpected transition journal')
        before,after=State.decode(journal[40:144]),State.decode(journal[144:])
        require(before==running and after.size>before.size, 'unlinked semantic transition')
        running=after
    return running


def verify_aggregate(host, image, receipt, expected_policy=MAPPER):
    journal=verified_journal(host,image,receipt)
    require(len(journal)==144 and journal[:40]==b'CTCHAIN2'+expected_policy,'wrong aggregate journal')
    return State.decode(journal[40:])


@dataclass(frozen=True)
class CountedProof:
    payload: object
    count: int
    posting: bytes | None


class CountedSource:
    def __init__(self, source):
        self.source=source
        leaves={key:sealed(len(positions),source.trees[key][1].root()) for key,positions in source.positions.items()}
        self.map=Patricia(leaves)

    def query(self,key,low,high,latest):
        proof=replace(self.source.query(key,low,high,latest),key_path=self.map.open(key))
        if key not in self.source.positions:
            return CountedProof(proof,0,None)
        return CountedProof(proof,len(self.source.positions[key]),self.source.trees[key][1].root())


def read_counted(state,pin,original,key,low,high,latest,evidence,consistency):
    require(type(state) is State and type(evidence) is CountedProof and uint(pin) and uint(high) and high<=pin,
            'invalid counted-state CT read')
    verify_consistency(pin,state.size,original,state.raw,consistency)
    value=verify_key(state.counted,key,evidence.payload.key_path)
    if value is None:
        require(evidence.count==0 and evidence.posting is None,'absent key count')
    else:
        require(uint(evidence.count) and 0<evidence.count<=state.size and digest(evidence.posting)
                and sealed(evidence.count,evidence.posting)==value,'invalid posting count or root')
    return read_payload_rows(evidence.posting,state.size,low,high,latest,evidence.payload)
