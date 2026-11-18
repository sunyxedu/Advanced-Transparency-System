"""A proof-certified native VIndex and a payload-binding companion on original CT checkpoints."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory, split_size
from rfc_catalog_query import verify_consistency
from vindex_history import LEFT, RIGHT, OPEN, JOIN, Opening, digest, leaf, uint, verify_ordered_window, window


MAPPER = bytes.fromhex('e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36')


@dataclass(frozen=True)
class Anchor:
    size: int
    raw: bytes
    native: bytes
    payload: bytes

    @classmethod
    def journal(cls, body, expected_policy=MAPPER):
        require(type(body) is bytes and len(body)==144 and body[:8]==b'CTVX0001'
                and digest(expected_policy) and body[8:40]==expected_policy, 'unexpected execution journal or mapper')
        n=int.from_bytes(body[40:48],'big')
        require(n<=1<<20, 'unsupported proof horizon')
        return cls(n,body[48:80],body[80:112],body[112:144])

    def check_native(self, lookup):
        require(lookup['From']==0 and lookup['Size']==self.size and lookup['Source']==self.raw.hex()
                and lookup['Map']==self.native.hex(), 'lookup does not open the certified native index')


def verified_journal(binary, pinned_image, receipt):
    """Use an out-of-band image ID. The verifier needs the receipt and no input records."""
    require(type(pinned_image) is str and len(pinned_image)==64 and bytes.fromhex(pinned_image).hex()==pinned_image,
            'noncanonical verifier image ID')
    with TemporaryDirectory() as tmp:
        journal=Path(tmp)/'verified.journal'
        proc=subprocess.run([binary,'verify',pinned_image,receipt,journal],capture_output=True)
        require(proc.returncode==0,'semantic execution receipt did not verify')
        return journal.read_bytes()


def verify_receipt(binary, pinned_image, receipt, expected_policy=MAPPER):
    return Anchor.journal(verified_journal(binary,pinned_image,receipt),expected_policy)


def key_bytes(key):
    return type(key) is bytes and 1<=len(key)<=1024 and all(0x21<=c<=0x7e for c in key)


def varint(v):
    output=bytearray()
    while v>=128:
        output.append(128|v%128)
        v>>=7
    output.append(v)
    return bytes(output)


def bit(key, b):
    pos=b//8
    byte=key[pos] if pos<len(key) else (0 if pos==len(key) else 255)
    return byte >> (7-b%8) & 1


def value_hash(key, value):
    return sha256(b'\0'+varint(len(key))+key+b'\x20'+value).digest()


def fork_hash(b, left, right):
    return sha256(b'\1'+varint(b)+left+right).digest()


def bound_leaf(position, raw_hash):
    return sha256(b'\2'+position.to_bytes(8,'big')+raw_hash).digest()


@dataclass(frozen=True)
class KeyPath:
    key: bytes
    value: bytes
    steps: tuple


def verify_key(root, key, evidence):
    require(digest(root) and key_bytes(key), 'invalid map root or canonical key')
    if evidence is None:
        require(root==TreeHash.empty, 'missing nonempty Patricia path')
        return None
    require(type(evidence) is KeyPath and key_bytes(evidence.key) and digest(evidence.value)
            and type(evidence.steps) is tuple and len(evidence.steps)<=8193, 'invalid Patricia opening')
    node=value_hash(evidence.key,evidence.value)
    previous=8193
    for depth,sibling in evidence.steps:
        require(type(depth) is int and 0<=depth<previous and digest(sibling)
                and bit(key,depth)==bit(evidence.key,depth), 'incorrect Patricia route')
        node=fork_hash(depth,sibling,node) if bit(key,depth) else fork_hash(depth,node,sibling)
        previous=depth
    require(node==root,'Patricia root mismatch')
    return evidence.value if evidence.key==key else None


class Patricia:
    """Independent range-partition construction for testing the guest's sorted stack algorithm."""

    def __init__(self, values):
        keys=sorted(values)
        self.nodes={}
        self.root=TreeHash.empty
        if not keys:
            return
        tasks=[(0,len(keys),None)]
        complete=[]
        while tasks:
            lo,hi,b=tasks.pop()
            if b is not None:
                right,left=complete.pop(),complete.pop()
                node=fork_hash(b,left,right)
                self.nodes[node]=(b,left,right)
            elif hi-lo==1:
                key=keys[lo]
                node=value_hash(key,values[key])
                self.nodes[node]=(key,values[key])
            else:
                b=next(j for j in range(8*min(len(keys[lo]),len(keys[hi-1]))+8)
                       if bit(keys[lo],j)!=bit(keys[hi-1],j))
                mid=bisect_left(keys,1,lo,hi,key=lambda k:bit(k,b))
                require(lo<mid<hi,'degenerate sorted Patricia split')
                tasks.extend(((lo,hi,b),(mid,hi,None),(lo,mid,None)))
                continue
            complete.append(node)
        self.root,=complete

    def open(self,key):
        if not self.nodes:
            return None
        cur,steps=self.root,[]
        while len(self.nodes[cur])==3:
            b,left,right=self.nodes[cur]
            if bit(key,b):
                cur=right
                steps.append((b,left))
            else:
                cur=left
                steps.append((b,right))
        actual,value=self.nodes[cur]
        return KeyPath(actual,value,tuple(reversed(steps)))


@dataclass(frozen=True)
class PayloadProof:
    key_path: KeyPath | None
    opening: Opening | None
    records: tuple
    boundaries: tuple


def direct_opening(positions,subroot,low,high,latest,count=None):
    """Build the canonical complete window from direct subtree access; ranks aid only generation."""
    count=len(positions) if count is None else count
    first=bisect_left(positions,high if latest else low,0,count)
    stop=bisect_left(positions,high,0,count)
    left,right=first-int(first>0),stop+int(stop<count)
    before=positions[first-1] if first else None
    after=positions[stop] if stop<count else None
    hits=tuple(positions[first:stop])
    hidden,ops=[],bytearray()
    def visit(start,size):
        if start+size<=left or right<=start:
            hidden.append(subroot(start,size))
            ops.append(LEFT if start+size<=left else RIGHT)
        elif size==1:
            ops.append(OPEN)
        else:
            split=split_size(size)
            visit(start,split)
            visit(start+split,size-split)
            ops.append(JOIN)
    visit(0,count)
    return Opening(before,hits,after,tuple(hidden),bytes(ops)),left,right


class SourceIndex:
    def __init__(self, records, keys):
        require(len(records)==len(keys),'projection length mismatch')
        self.records=tuple(records)
        self.hashes=tuple(TreeHash.leaf(r) for r in records)
        self.raw=Directory(TreeHash,True)
        self.positions={}
        self.trees={}
        native, payload={},{}
        for p,items in enumerate(keys):
            self.raw.append_leaf(self.hashes[p])
            for key in set(items):
                require(key_bytes(key),'invalid canonical key')
                if key not in self.positions:
                    self.positions[key]=[]
                    self.trees[key]=(Directory(TreeHash,True),Directory(TreeHash,True))
                self.positions[key].append(p)
                normal,bound=self.trees[key]
                normal.append_leaf(leaf(p))
                bound.append_leaf(bound_leaf(p,self.hashes[p]))
        for key,(normal,bound) in self.trees.items():
            native[key], payload[key]=normal.root(),bound.root()
        self.native,self.payload=Patricia(native),Patricia(payload)

    def anchor(self):
        return Anchor(len(self.records),self.raw.root(),self.native.root,self.payload.root)

    def query(self,key,low,high,latest):
        window(0,len(self.records),low,high,latest)
        evidence=self.payload.open(key)
        if key not in self.positions:
            return PayloadProof(evidence,None,(),())
        positions=self.positions[key]
        tree=self.trees[key][1].at(len(positions))
        opening,left,right=direct_opening(positions,tree.subroot,low,high,latest)
        opened=positions[left:right]
        records=tuple(self.records[p] for p in opened if low<=p<high)
        boundaries=tuple(self.hashes[p] for p in opened if not low<=p<high)
        return PayloadProof(evidence,opening,records,boundaries)


def read_payload(anchor, pin, original, key, low, high, latest, proof, consistency):
    """anchor came from verify_receipt; original is authenticated by the input log's chronology policy."""
    require(type(anchor) is Anchor and type(proof) is PayloadProof and uint(pin) and uint(high)
            and high<=pin, 'query exceeds authenticated CT pin')
    verify_consistency(pin,anchor.size,original,anchor.raw,consistency)
    value=verify_key(anchor.payload,key,proof.key_path)
    return read_payload_rows(value,anchor.size,low,high,latest,proof)


def read_payload_rows(value, size, low, high, latest, proof):
    """value and the raw pin are authenticated by the caller's specific state format."""
    require(type(proof.records) is tuple and type(proof.boundaries) is tuple and len(proof.boundaries)<=2,
            'invalid payload evidence')
    records, front=iter(proof.records),iter(proof.boundaries)
    found=[]
    end=object()
    def row(p):
        if low<=p<high:
            body=next(records,end)
            require(type(body) is bytes,'missing raw payload')
            h=TreeHash.leaf(body)
            found.append((p,body))
        else:
            h=next(front,end)
            require(digest(h),'missing boundary digest')
        return bound_leaf(p,h)
    positions=verify_ordered_window(value,0,size,low,high,latest,proof.opening,row)
    require(tuple(p for p,_ in found)==positions and next(records,end) is end and next(front,end) is end,
            'inconsistent returned payload set')
    return tuple(found)
