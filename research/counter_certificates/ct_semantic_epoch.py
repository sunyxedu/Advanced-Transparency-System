"""Witness generation for batched, exact VIndex transitions with authenticated per-key counts."""

from dataclasses import dataclass, replace
from hashlib import sha256
import struct

from ct_cold_disclosure import TreeHash
from ct_patricia_overlay import ordered_keys, overlay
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

    @property
    def anchor_cost(self):
        # Revealing this leaf replaces a pair of digests with the two value
        # roots, a four-byte key length, the key and an eight-byte count.
        return 12+len(self.key)


@dataclass(frozen=True, slots=True, eq=False)
class Branch:
    split: int
    left: object
    right: object
    roots: tuple
    minimum: bytes
    maximum: bytes
    leaves: int
    anchor_cost: int


def item(key,count,native,bound):
    return Item(key,count,native,bound,(value_hash(key,native),value_hash(key,sealed(count,bound))))


def branch(split,left,right):
    return Branch(split,left,right,tuple(fork_hash(split,l,r) for l,r in zip(left.roots,right.roots)),
                  left.minimum,right.maximum,left.leaves+right.leaves,70+min(left.anchor_cost,right.anchor_cost))


def different(a,b):
    for i,(x,y) in enumerate(zip(a,b)):
        if x!=y:
            return 8*i+8-(x^y).bit_length()
    require(len(a)<len(b),'duplicate or unordered Patricia atoms')
    return 8*len(a)+8-b[len(a)].bit_length()


def peaks(tree):
    return tuple(p for p in reversed(tree.peaks) if p is not None)


def collect_cut(root, keys, *, merged=True, all_present=False):
    if root is None or not keys:
        return [],[],([(0,False)]*len(keys) if merged else None)
    ranks=None
    # The separate-route comparator switches to one full traversal for dense batches.
    all_open=len(keys)>=root.leaves
    opened=set()
    if merged and all_present and len(keys)==root.leaves:
        ranks=[(i,True) for i in range(len(keys))]
        all_open=True
    elif merged and all_present and len(keys)<=8:
        ranks=[]
        for k in keys:
            node,rank=root,0
            while isinstance(node,Branch):
                opened.add(node)
                if bit(k,node.split):
                    rank+=node.left.leaves
                    node=node.right
                else:
                    node=node.left
            require(node.key==k,'inconsistent native lookup')
            opened.add(node)
            ranks.append((rank,True))
        all_open=False
    elif merged:
        opened,ranks=overlay(root,keys,Branch,different)
        all_open=False
    elif not all_open:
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
    return pieces,splits,ranks


def put32(tape,value):
    tape.extend(struct.pack('<I',value))


class Archive:
    def __init__(self,policy=MAPPER,*,storage=None,merged=True):
        require(digest(policy),'invalid configured mapper identity')
        self.policy=policy
        self.merged=merged
        require(storage is None or (storage.raw.count==0 and not storage.by_key),'expected an empty shared archive')
        self.storage=storage
        self.raw=Directory(TreeHash,False) if storage is None else storage.raw
        self.lists={} if storage is None else storage.by_key
        self.map=None
        self.state=GENESIS

    def prepare(self, records, labels, journal=None):
        """Append an honest batch and return witness bytes, public endpoints, and cut sizes."""
        records=tuple(records)
        labels=tuple(tuple(row) for row in labels)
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
        end=old.size+len(records)
        if self.storage is None:
            require(self.raw.count==old.size,'unlinked raw frontier')
            prior_raw=peaks(self.raw)
        else:
            self.storage.ingest_raw(old.size,records)
            self.storage.align_stride(end)
            prior_raw=[]
            left=0
            for height in reversed(range(old.size.bit_length())):
                width=1<<height
                if width&old.size:
                    prior_raw.append(self.raw.layers[height][left//width])
                    left+=width
        tape=bytearray(b'CTVW0002'+old.encode()+journal+b''.join(prior_raw))
        posting_hashes={}
        for p,(raw,keys) in enumerate(zip(records,labels),old.size):
            if self.storage is None:
                h=TreeHash.leaf(raw)
                self.raw.append_leaf(h)
            else:
                h=self.raw.layers[0][p]
            tape.extend(h)
            for k in set(keys):
                incoming.setdefault(k,[]).append((p,h))
        keys=ordered_keys(incoming)
        put32(tape,len(keys))
        for key in keys:
            put32(tape,len(key))
            tape.extend(key)
            put32(tape,len(incoming[key]))
            for p,_ in incoming[key]:
                put32(tape,p-old.size)
        direct=self.map is not None and (len(keys)==self.map.leaves or len(keys)<=8)
        present=self.merged and direct and all(k in self.lists for k in keys)
        atoms,splits,placements=collect_cut(self.map,keys,merged=self.merged,all_present=present)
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
        old_at=new_at=consumed=0
        previous_old=None
        updates=0
        while old_at<len(atoms) or new_at<len(keys):
            prior,shown=atoms[old_at] if old_at<len(atoms) else (None,False)
            k=keys[new_at] if new_at<len(keys) else None
            if placements is not None:
                rank,found=placements[new_at] if k is not None else (None,False)
                if k is None or (prior is not None and rank>=consumed+prior.leaves):
                    action=KEEP
                elif rank==consumed:
                    action=UPDATE if found else INSERT
                    require(not found or (shown and prior.key==k),'overlay membership mismatch')
                else:
                    raise ValueError('overlay insertion rank lies inside an opaque item')
            elif k is not None and (prior is None or k<prior.minimum):
                action=INSERT
            elif k is not None and shown and k==prior.key:
                action=UPDATE
            else:
                require(k is None or prior.maximum<k,'a touched key was hidden in the old cut')
                action=KEEP
            this_old=None if action==INSERT else old_at
            if this_old is not None:
                consumed+=prior.leaves
            tape.append(action)
            if action==KEEP:
                node=prior
                old_at+=1
            else:
                if self.storage is None:
                    if action==INSERT:
                        self.lists[k]=Directory(TreeHash,False),Directory(TreeHash,False)
                    normal,companion=self.lists[k]
                    posting=None
                else:
                    posting=self.storage.posting(k)
                    normal,companion=posting.normal,posting.bound
                if action==UPDATE:
                    prior_bound=(peaks(companion) if posting is None else tuple(h for _,_,h in companion.peaks))
                    tape.extend(b''.join(peaks(normal))+b''.join(prior_bound))
                    old_at+=1
                for p,h in incoming[k]:
                    if p not in posting_hashes:
                        posting_hashes[p]=leaf(p),bound_leaf(p,h)
                    ordinal,binding=posting_hashes[p]
                    normal.append_leaf(ordinal)
                    if posting is None:
                        companion.append_leaf(binding)
                    else:
                        posting.positions.append(p)
                        companion.append(p,binding)
                node=item(k,normal.count,normal.root(),companion.root())
                updates+=1
                new_at+=1
            if current is not None:
                if previous_old is not None and this_old is not None:
                    require(previous_old+1==this_old,'old atom order')
                    depth=splits[previous_old]
                else:
                    depth=different(current.maximum,node.minimum)
                while stack and stack[-1][0]>depth:
                    d,left=stack.pop()
                    current=branch(d,left,current)
                require(not stack or stack[-1][0]<depth,'noncanonical adjacent splits')
                stack.append((depth,current))
            current=node
            previous_old=this_old
        if keys:
            while stack:
                depth,left=stack.pop()
                current=branch(depth,left,current)
            self.map=current
        roots=self.map.roots if self.map is not None else (TreeHash.empty,TreeHash.empty)
        raw_root=self.raw.root() if self.storage is None else self.raw.at(end).root
        self.state=State(end,raw_root,*roots)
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
