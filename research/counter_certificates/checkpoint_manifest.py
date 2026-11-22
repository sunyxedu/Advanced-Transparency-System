"""The source statement for a raw append, shared by conventional and buffered directory proofs."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from checkpoint_buffer import compact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
import nested_postings as hist
from packed_digit_runs import require
import rfc_source_batch as raw_batch
from vindex_history import digest


@dataclass(frozen=True,slots=True)
class Header:
    base:int
    count:int
    groups:int
    names:bytes
    tiles:tuple
    statement:bytes

    @classmethod
    def original(cls,policy,statement,tiles):
        require(type(statement) is bytes and len(statement)==124 and statement[:8]==b"CPSRC001" and
                statement[8:40]==policy,"wrong original frame or policy")
        base=int.from_bytes(statement[40:48],"big")
        count=int.from_bytes(statement[48:56],"big")
        groups=int.from_bytes(statement[56:60],"big")
        require(0<count<=1<<20 and len(tiles)==len(raw_batch.aligned_widths(base,base+count)) and all(map(digest,tiles))
                and sha256(b"CPRAWS01"+pack(">I",len(tiles))+b"".join(tiles)).digest()==statement[60:92],
                "different native tile list")
        names=statement[92:]
        require(groups or names==sha256(b"CPGRPS01"+bytes(4)).digest(),"different empty source grouping")
        return cls(base,count,groups,names,tuple(tiles),statement)


@dataclass(frozen=True, slots=True)
class Manifest:
    policy: bytes
    base: int
    count: int
    roots: tuple
    rows: tuple
    tree_catalogue: bool = False

    def entries(self):
        result = bytearray()
        for key, ref in self.rows:
            require(type(key) is int and 0 <= key < 1 << 256 and self.base <= ref.first <= ref.last < self.base+self.count,
                    "source entry outside its raw span")
            result.extend(key.to_bytes(32, "big"))
            result.extend(compact_ref(ref))
        return bytes(result)

    def statement(self):
        require(digest(self.policy) and type(self.base) is int and self.base >= 0 and
                0 < self.count <= 1 << 20 and self.base+self.count < 1 << 64 and
                len(self.roots) == len(raw_batch.widths(self.count, raw_batch.phase(self.base, self.count)))
                and all(map(digest, self.roots)) and len(self.rows) < 1 << 32, "invalid source manifest")
        forest = sha256(b"CPRAWS01"+pack(">I", len(self.roots))+b"".join(self.roots)).digest()
        distinct = pack(">I", len(self.rows))
        require(type(self.tree_catalogue) is bool,"invalid catalog format")
        if self.tree_catalogue:
            peaks = []
            for i,(key,ref) in enumerate(self.rows):
                require(type(key) is int and 0 <= key < 1 << 256 and self.base <= ref.first <= ref.last < self.base+self.count,
                        "source entry outside raw span")
                node = sha256(b"CPGROW02"+key.to_bytes(32,"big")+compact_ref(ref)).digest()
                while i & 1:
                    node = sha256(b"CPGPAIR2"+peaks.pop()+node).digest()
                    i >>= 1
                peaks.append(node)
            top = peaks.pop() if peaks else sha256(b"CPGEMPTY").digest()
            while peaks:
                top = sha256(b"CPGPAIR2"+peaks.pop()+top).digest()
            names = sha256(b"CPGRPS02"+distinct+top).digest()
            tag = b"CPSRC002"
        else:
            names = sha256(b"CPGRPS01"+distinct+self.entries()).digest()
            tag = b"CPSRC001"
        return tag+self.policy+pack(">QQ",self.base,self.count)+distinct+forest+names


def make(policy, base, raw, labels, *, tree_catalogue=False):
    require(all(type(row) is bytes for row in raw), "invalid raw source")
    return from_leaves(policy, base, [TreeHash.leaf(row) for row in raw], labels,tree_catalogue=tree_catalogue)


def from_leaves(policy, base, leaves, labels, *, tree_catalogue=False):
    require(len(leaves) == len(labels) and 0 < len(leaves) <= 1 << 20 and all(map(digest,leaves)),
            "incomplete source block")
    groups = {}
    for j, (leaf, names) in enumerate(zip(leaves, labels, strict=True)):
        require(all(key_bytes(k) for k in names), "invalid source key")
        value = hist.Node.single(base+j, leaf)
        for name in set(names):
            groups.setdefault(name, hist.Group()).append(value)
    payloads = tuple((route(name), groups[name].root()) for name in sorted(groups))
    roots = raw_batch.build_roots(leaves, raw_batch.phase(base, len(leaves)))
    if len({k for k,_ in payloads}) != len(payloads):
        raise ValueError("routed full-key collision")
    return Manifest(policy, base, len(leaves), roots, tuple((k,n.ref) for k,n in payloads),tree_catalogue), payloads


def starting_peaks(tree, base):
    cut, start, out = tree.at(base), 0, []
    for bit in reversed(range(base.bit_length())):
        if base & (1 << bit):
            out.append(cut.subroot(start, 1 << bit))
            start += 1 << bit
    return tuple(out)


def raw_input(base, rows, *, tree_catalogue=False):
    require(type(tree_catalogue) is bool and (not tree_catalogue or 0 < len(rows) <= 1 << 20),"invalid catalog frame")
    count = len(rows) | (int(tree_catalogue) << 31)
    return pack(">Q",base)+pack("<I",count)+b"".join(pack("<I",len(r))+r for r in rows)
