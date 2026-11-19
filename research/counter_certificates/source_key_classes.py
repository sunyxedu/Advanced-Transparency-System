"""Certify shared posting histories by checking the membership count of each touched key class."""

from dataclasses import dataclass
from struct import pack

import checkpoint_manifest as cm
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
import nested_postings as hist
from packed_digit_runs import require
import rfc_source_batch as raw_batch


@dataclass(frozen=True, slots=True)
class Dictionary:
    keys: tuple
    classes: tuple

    def members(self):
        require(len(self.keys)==len(self.classes) and all(key_bytes(k) for k in self.keys)
                and all(a<b for a,b in zip(self.keys,self.keys[1:])), "invalid ordered source dictionary")
        sizes=[]
        for c in self.classes:
            require(type(c) is int and 0<=c<=len(sizes),"noncanonical source class number")
            if c==len(sizes):
                sizes.append(0)
            sizes[c]+=1
        return sizes

    def wire(self):
        c=len(self.members())
        d=len(self.keys)
        width=((c-1).bit_length()+7)//8 if 1<c<d else 0
        out=bytearray(pack(">II",d,c))
        for key,cls in zip(self.keys,self.classes):
            out.extend(pack(">H",len(key)))
            out.extend(key)
            if width:
                out.extend(cls.to_bytes(width,"big"))
        return bytes(out)


def partition(rows,*,identity=False):
    """Refine equal prefixes one original row at a time, retaining only the latest class per name."""
    state={}
    serial=0
    for row in rows:
        successors={}
        for name in set(row):
            require(key_bytes(name),"invalid actual mapper output")
            old=state.get(name,0)
            if old not in successors:
                serial+=1
                successors[old]=serial
            state[name]=successors[old]
    keys=tuple(sorted(state))
    if identity:
        return Dictionary(keys,tuple(range(len(keys))))
    canonical={}
    classes=tuple(canonical.setdefault(state[k],len(canonical)) for k in keys)
    return Dictionary(keys,classes)


def source_input(base,raw,dictionary):
    return b"CPCLASS1"+pack(">Q",base)+pack("<I",len(raw))+dictionary.wire()+b"".join(pack("<I",len(r))+r for r in raw)


def checked(policy,base,raw,rows,dictionary):
    sizes=dictionary.members()
    ranks={k:i for i,k in enumerate(dictionary.keys)}
    seen=[False]*len(ranks)
    groups=[hist.Group() for _ in sizes]
    leaves=[]
    pairs=nonempty=incidences=0
    for pos,(record,names) in enumerate(zip(raw,rows,strict=True),base):
        leaf=TreeHash.leaf(record)
        leaves.append(leaf)
        touched={}
        for name in set(names):
            require(name in ranks,"unlisted emitted key")
            rank=ranks[name]
            seen[rank]=True
            c=dictionary.classes[rank]
            touched[c]=touched.get(c,0)+1
            incidences+=1
        if touched:
            atom=hist.Node.single(pos,leaf)
            nonempty+=1
        for c,hits in touched.items():
            require(hits==sizes[c],"partial source class")
            groups[c].append(atom)
            pairs+=1
    require(all(seen),"unused dictionary entry")
    nodes=[g.root() for g in groups]
    entries=tuple((route(k),nodes[c].ref) for k,c in zip(dictionary.keys,dictionary.classes))
    roots=raw_batch.build_roots(leaves,raw_batch.phase(base,len(raw)))
    result=cm.Manifest(policy,base,len(raw),roots,entries)
    return result,dict(keys=len(ranks),classes=len(groups),incidences=incidences,class_rows=pairs,
                       atom_hashes=nonempty,join_hashes=pairs-len(groups))
