"""Sparse ordered-name lookups at actual source-frame catalogue roots."""

from bisect import bisect_left
from hashlib import sha256
from struct import pack

import block_catalogue as old
from checkpoint_buffer import compact_ref
from compact_history_read import exact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import key_bytes
import external_prefix_caps as caps
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import digest, uint


class OriginalRows:
    empty=sha256(b"CPGEMPTY").digest()

    @staticmethod
    def join(a,b):
        return sha256(b"CPGPAIR2"+a+b).digest()


def by_name(kind, key):
    return key if kind=="source-v2" else route(key).to_bytes(32,"big")


def leaf(kind, label, ref):
    if kind == "source-v2":
        return sha256(b"CPGROW02"+route(label).to_bytes(32,"big")+compact_ref(ref)).digest()
    value = old.value_hash(ref) if isinstance(ref,hist.Ref) else ref
    require(digest(value),"bad routed row")
    return old.map_leaf(label,value)


def commitment(kind, count, root):
    return sha256(b"CPGRPS02"+pack(">I",count)+root).digest() if kind=="source-v2" else root


def reconstruct(positions, payloads, lo, hi):
    xs=positions[bisect_left(positions,lo):bisect_left(positions,hi)]
    if not xs or any(p not in payloads for p in xs):
        return None
    group=hist.Group()
    for p in xs:
        group.append(hist.Node.single(p,TreeHash.leaf(payloads[p])))
    return group.root().ref


def rows_table(kind, keys, positions, payloads, base, count):
    table={}
    for k in keys:
        ref=reconstruct(positions.get(k,()),payloads,base,base+count)
        if ref is not None:
            table[by_name(kind,k)]=ref
    return table


def root_of(kind,rows):
    dom=OriginalRows if kind=="source-v2" else TreeHash
    tree=Directory(dom,True)
    for k,r in sorted(rows.items()):
        tree.append_leaf(leaf(kind,k,r))
    return tree


class Catalogue:
    def __init__(self,kind,base,count,pairs):
        require(kind in ("source-v2","routed-v1"),"unknown source catalogue")
        self.kind,self.base,self.count=kind,base,count
        rows=sorted((by_name(kind,k),n) for k,n in pairs)
        self.labels=[k for k,_ in rows]
        self.nodes={k:n for k,n in rows}
        require(len(self.nodes)==len(rows),"duplicate original catalogue group")
        self.tree=root_of(kind,{k:n.ref for k,n in rows})
        self.root=commitment(kind,len(rows),self.tree.root())

    def prove(self,keys,positions,payloads):
        kind=self.kind
        if not keys or not self.labels:
            return None
        known=rows_table(kind,keys,positions,payloads,self.base,self.count)
        if len(known)==len(self.labels) and commitment(kind,len(known),root_of(kind,known).root())==self.root:
            return 0
        targets={by_name(kind,k):j for j,k in enumerate(keys)}
        selected=set()
        for q in targets:
            i=bisect_left(self.labels,q)
            if i<len(self.labels) and self.labels[i]==q:
                selected.add(i)
            else:
                if i:
                    selected.add(i-1)
                if i<len(self.labels):
                    selected.add(i)
        ranked=[]
        prev=b""
        for i in sorted(selected):
            k=self.labels[i]
            if k in targets:
                name=targets[k]
            else:
                name=k
                shared=0
                while shared<min(len(prev),len(k)) and prev[shared]==k[shared]:
                    shared+=1
                label=[shared,k[shared:]]
                if len(caps.encode(label))<len(caps.encode(k)):
                    name=label
            prev=k
            ref=self.nodes[k].ref
            if known.get(k)==ref:
                body=None
            elif kind=="routed-v1" and k not in targets:
                body=old.value_hash(ref)
            elif ref.count==1 and ref.first in payloads:
                body=ref.first
            else:
                body=compact_ref(ref)
            ranked.append([i,name,body])
        hidden=[]
        cut=self.tree.at(len(self.labels))
        visit(len(self.labels),[(i,i+1) for i in sorted(selected)],lambda a,w:hidden.append(cut.subroot(a,w)),
              lambda _:None,lambda *_:None)
        return [ranked,b"".join(hidden)]


def read(kind,base,count,distinct,root,keys,positions,payloads,proof):
    require(kind in ("source-v2","routed-v1") and keys==sorted(set(keys)) and all(key_bytes(k) for k in keys)
            and uint(base) and uint(count) and count and uint(distinct) and digest(root),"invalid source catalogue query")
    dom=OriginalRows if kind=="source-v2" else TreeHash
    if not keys or distinct==0:
        require(proof is None and (distinct or commitment(kind,0,dom.empty)==root),"wrong empty source catalogue")
        return {}
    targets=[by_name(kind,k) for k in keys]
    known=rows_table(kind,keys,positions,payloads,base,count)
    if type(proof) is int:
        require(proof==0 and len(known)==distinct and commitment(kind,distinct,root_of(kind,known).root())==root,
                "claimed returned raw records do not reconstruct all source groups")
        return {k:known[t] for k,t in zip(keys,targets,strict=True) if t in known}
    require(type(proof) is list and len(proof)==2 and type(proof[0]) is list and proof[0]
            and type(proof[1]) is bytes and len(proof[1])%32==0,"incorrect sparse source catalogue")
    leaves,values,rank = {},{},{}
    prev=b""
    previous_rank=-1
    for row in proof[0]:
        require(type(row) is list and len(row)==3,"incorrect opened source row")
        i,name,body=row
        require(uint(i) and previous_rank<i<distinct,"duplicate or misplaced row rank")
        if type(name) is int:
            require(0<=name<len(keys),"unknown requested source name")
            label=targets[name]
        elif type(name) is list:
            require(len(name)==2 and uint(name[0]) and name[0]<=len(prev) and type(name[1]) is bytes,
                    "invalid adjacent name prefix")
            label=prev[:name[0]]+name[1]
        else:
            label=name
        require(type(label) is bytes and (not prev or prev<label) and
                (key_bytes(label) if kind=="source-v2" else len(label)==32),"unordered original group names")
        if body is None:
            require(label in known,"unknown implicit source group")
            ref=known[label]
        elif type(body) is int:
            require(body in payloads and base<=body<base+count,"unreturned raw page for singleton group")
            ref=hist.atom(body,TreeHash.leaf(payloads[body]))
        elif kind=="routed-v1" and type(body) is bytes and len(body)==32:
            require(label not in targets,"missing positive routed group")
            ref=body
        else:
            ref=exact_ref(body)
        if isinstance(ref,hist.Ref):
            require(base<=ref.first<=ref.last<base+count,"group outside original source frame")
        leaves[i]=leaf(kind,label,ref)
        values[label]=ref
        rank[label]=i
        prev,previous_rank=label,i
    outside=iter(proof[1][j:j+32] for j in range(0,len(proof[1]),32))
    def hidden(_a,_w):
        value=next(outside,None)
        require(digest(value),"missing original group sibling")
        return value
    got=visit(distinct,[(i,i+1) for i in leaves],hidden,lambda i:leaves[i],dom.join)
    require(next(outside,None) is None and commitment(kind,distinct,got)==root,"different source catalogue")
    sequence=list(values)
    result,used={},set()
    for k,t in zip(keys,targets,strict=True):
        if t in values:
            require(isinstance(values[t],hist.Ref),"opaque positive source group")
            result[k]=values[t]
            used.add(t)
        else:
            j=bisect_left(sequence,t)
            left=sequence[j-1] if j else None
            right=sequence[j] if j<len(sequence) else None
            require((rank[left] if left is not None else -1)+1==(rank[right] if right is not None else distinct),
                    "source gap spans a hidden rank")
            used.update(v for v in (left,right) if v is not None)
    require(used==set(sequence),"unnecessary original group rows")
    return result
