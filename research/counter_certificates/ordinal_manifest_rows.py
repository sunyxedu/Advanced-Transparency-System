"""Open original grouped source names and lexical gaps through one existing terminal ordinal forest."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, replace

from age_hash_forest import Suite, ranks
import compact_manifest_projection as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes, varint
from monotone_graph import Reader
from packed_digit_runs import require
from registered_rows import Entry, VerifiedGroupSource
from selective_manifest_frame import Opened, _rows, _read_rows, cut_bounds, cut_header
from vindex_history import digest, uint


def _frontier(suite, count, leaves, root, *, head=None, packet=None):
    """Reconstruct the native newest-first forest with one opaque digest per omitted maximal subtree."""
    ids=list(leaves)
    require(uint(count) and digest(root) and all(uint(i) and i<count and digest(leaves[i]) for i in ids)
            and all(a<b for a,b in zip(ids,ids[1:])),
            "unordered ordinal or row outside the terminal grouped forest")
    if not ids:
        require(packet in (None,b""),"unused native ordinal frontier")
        return b""
    reader=None if packet is None else Reader(packet)
    wire=bytearray()
    def opaque(node):
        if reader is not None:
            return reader.take(32)
        wire.extend(node.value)
        return node.value
    n=len(ids)
    def block(node,start,h):
        nonlocal n
        if not n or ids[n-1]<start:
            return opaque(node)
        if h==0:
            require(ids[n-1]==start and (reader is not None or node.value==leaves[start]),
                    "different native group occurrence")
            n-=1
            return leaves[start]
        mid=start+(1<<(h-1))
        right=block(None if reader else node.right,mid,h-1)
        left=block(None if reader else node.left,start,h-1)
        return suite.join(h,left,right)
    stop=count
    headers=[]
    for h in ranks(count):
        if n==0:
            break
        start=stop-(1<<h)
        node=None if reader else head.block
        headers.append((h,block(node,start,h)))
        if reader is None:
            head=head.tail
        stop=start
    top=opaque(head) if stop else suite.empty
    for h,node in reversed(headers):
        top=suite.header(h,node,top)
    require(n==0 and suite.root(count,top)==root,"different original terminal ordinal forest")
    if reader is not None:
        reader.done()
    return bytes(wire)


@dataclass
class Segment:
    opened: Opened
    extent: int
    offsets: list
    names: list

    def excludes(self, name):
        """Trusted name order and two adjacent original ordinals certify a missing name, including end gaps."""
        j=bisect_left(self.names,name)
        if j<len(self.names) and self.names[j]==name:
            return False
        lower=self.offsets[j-1] if j else -1
        upper=self.offsets[j] if j<len(self.names) else self.extent
        return upper==lower+1


def _ranked(rows, public):
    """The common gap certificate needs only the predecessor and successor of a missing name."""
    selected=set()
    for name in public:
        p=bisect_left(rows,name)
        if p<len(rows):
            selected.add(p)
        if p and (p==len(rows) or rows[p]!=name):
            selected.add(p-1)
    return sorted(selected)


def _neighbors(records):
    previous,following={},{}
    for i,(name,_) in records.items():
        if name in previous:
            following[previous[name]]=i
        previous[name]=i
    return following


def _tags(p, records, actual=None, reader=None):
    """Age-sliced key history can infer prior ranks and forward pointers among opened original entries."""
    previous={}
    nxt=_neighbors(records)
    output=[]
    tags={}
    literal=reader is None or reader.number(1)
    require(literal in (0,1), "invalid ordinal occurrence mode")
    for i,(key,ref) in records.items():
        old=previous.get(key)
        if actual is not None:
            row=actual[i]
            require(row.key==key and row.pos==ref.first and row.leaf==TreeHash.leaf(ref.encode()),
                    "different original grouped posting descriptor")
            past=0 if row.rank==1 else 1 if old and old.following==i+1 else 2
            future=0 if not row.following else 1 if nxt.get(i)==row.following-1 else 2
            output.append(bytes([past+3*future])+(varint(row.rank-2)+row.prior if past==2 else b"")+
                          (varint(row.following-i-2) if future==2 else b""))
        else:
            flag=reader.number(1) if literal else 0
            require(flag<9,"invalid ordinal rank fields")
            future,past=divmod(flag,3)
            if past==0:
                rank,prior=1,p.start(key)
            elif past==1:
                require(old is not None and old.following==i+1,"missing native predecessor")
                rank,prior=old.rank+1,old.chain(p)
            else:
                rank,prior=2+compact.natural(reader),reader.take(32)
            if future==1:
                require(i in nxt,"missing disclosed successor")
            after=0 if future==0 else nxt[i]+1 if future==1 else i+2+compact.natural(reader)
            require(rank<1<<64 and after<1<<64, "overflowing native occurrence")
            row=Entry(key,rank,ref.first,TreeHash.leaf(ref.encode()),prior,after)
        tags[i]=row.tag(p)
        previous[key]=row
    fields=b"\x00" if all(v==b"\x00" for v in output) else b"\x01"+b"".join(output)
    return tags,fields


def encode(menu, cells, views=None):
    source=menu.source
    views=menu.views if views is None else views
    require(isinstance(source,VerifiedGroupSource) and cells<=menu.cells.keys(),"invalid native group demand")
    archive=menu.prover.archive
    by_route={route(name):name for name in menu.prover.positions}
    by_epoch=defaultdict(set)
    for k,e in cells:
        by_epoch[e].add(menu.names[k])
    names,objects=set(menu.names),{}
    required=set()
    for e in sorted(by_epoch):
        m=menu.manifests[e-1]
        labels=[by_route[k] for k,_ in m.rows]
        require(all(a<b for a,b in zip(labels,labels[1:])),"different original name order")
        ids=_ranked(labels,by_epoch[e])
        names.update(labels[i] for i in ids)
        objects[e]=m,ids
        required.update((e,k) for k,_ in m.rows if (e,k) in menu.relevant[e] and by_route[k] in by_epoch[e])
    extra={p:TreeHash.leaf(menu.prover.records[p]) for g in sorted(required)
           for p in menu.group_positions[g] if p not in menu.payloads}
    unknown=sorted(names-set(menu.names))
    out=bytearray(b"SWord001"+varint(len(unknown)))
    for name in unknown:
        out.extend(varint(len(name))+name)
    pool=compact.Pool([route(name) for name in sorted(names)],menu.payloads,extra)
    records={}
    out.extend(varint(len(objects)))
    for e,(m,ids) in objects.items():
        runs=[]
        for i in ids:
            if runs and runs[-1][1]==i:
                runs[-1]=(runs[-1][0],i+1)
            else:
                runs.append((i,i+1))
        out.extend(varint(e))
        if e-1 not in views:
            out.extend(cut_header(m))
        out.extend(varint(len(runs)))
        prior=0
        for a,b in runs:
            out.extend(varint(a-prior)+varint(b-a-1))
            prior=b
        selected=tuple(m.rows[i] for i in ids)
        out.extend(_rows(pool,replace(m,rows=selected),e,menu.group_positions,required))
        first=views[e].cut.events-len(m.rows)
        records.update({first+i:m.rows[i] for i in ids})
    tags,fields=_tags(source[0],records,actual=archive.rows)
    final=views[source[1].index]
    witness=_frontier(archive.store.suite,final.cut.events,tags,final.row_root,head=archive.store.head)
    return extra,bytes(out)+fields+witness


def read(source,views,public,payloads,extra,packet,ordered_scope):
    require(isinstance(source,VerifiedGroupSource) and ordered_scope==source[0].scope,
            "original mapper group order is not authorized")
    r=Reader(packet)
    require(r.take(8)==b"SWord001","wrong native ordinal proof")
    count=compact.natural(r)
    require(count<=len(packet)//2,"oversized guard table")
    names=set(public)
    unknown=[]
    for _ in range(count):
        length=compact.natural(r)
        require(0<length<=1024,"invalid guard name")
        name=r.take(length)
        require(key_bytes(name) and name not in names and (not unknown or unknown[-1]<name),"duplicate or invalid guard")
        names.add(name)
        unknown.append(name)
    labels={route(name):name for name in names}
    require(len(labels)==len(names),"different original names share a route")
    known=[route(name) for name in sorted(names)]
    pool=compact.Pool(known,payloads,extra)
    epochs=compact.natural(r)
    require(epochs<=source[1].index and epochs<=len(packet),"oversized ordinal epoch list")
    records,segments={},{}
    previous=0
    seen=set()
    for _ in range(epochs):
        e=compact.natural(r)
        require(previous<e and e in views,"unissued source interval")
        previous=e
        if e-1 in views:
            old,end=views[e-1].cut,views[e].cut
            base,first=old.size,old.events
        else:
            base,first,end=cut_bounds(source,views,e,r)
        size=end.events-first
        nruns=compact.natural(r)
        require(nruns<=len(packet)//2,"oversized native ordinal run count")
        ids=[]
        start=0
        for j in range(nruns):
            gap,span=compact.natural(r),1+compact.natural(r)
            require((j==0 or gap>0) and start+gap+span<=size and len(ids)+span<=len(known),
                    "noncanonical or oversized original ordinal run")
            start+=gap
            ids.extend(range(start,start+span))
            start+=span
        rows,expanded=_read_rows(pool,base,end.size-base,len(ids),e,r)
        require(all(k in labels for k,_ in rows),"undeclared original group name")
        ordered=[labels[k] for k,_ in rows]
        require(all(a<b for a,b in zip(ordered,ordered[1:])),"unordered native group opening")
        seen.update(ordered)
        records.update({first+i:row for i,row in zip(ids,rows,strict=True)})
        segments[e]=Segment(Opened(e,base,end.size,rows,expanded),size,ids,ordered)
    require(set(unknown)<=seen,"unused lexical guard")
    tags,_=_tags(source[0],records,reader=r)
    final=views[source[1].index]
    _frontier(Suite(source[0].scope),final.cut.events,tags,final.row_root,packet=r.take(len(packet)-r.at))
    r.done()
    return segments
