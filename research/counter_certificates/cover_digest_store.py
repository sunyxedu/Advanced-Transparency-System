"""A detached hash store for canonical archived windows; all bands share one occurrence/record column."""

from bisect import bisect_left
from hashlib import sha256

import zstandard
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from covering_history import Band,schedule
from monotone_graph import Reader
from packed_digit_runs import require
from pascal_range_index import Layout,exact_height,optimal_split
from rank_page_cover import Directory
from snapshot_hash_archive import occurrence
from weighted_group_dictionary import branch


def traversal(n,threshold):
    """Public retained cell addresses; the band descriptor already contains the root."""
    def visit(i,size,limits,high):
        if size<2:
            return
        if high and size<n:
            yield i,size
        if size<=threshold:
            return
        m,l,r=optimal_split(*limits,size)
        yield from visit(i,m,l,True)
        yield from visit(i+m,size-m,r,True)
    if n:
        yield from visit(0,n,(exact_height(n),)*3,False)


def save(covers,threshold):
    require(type(threshold) is int and threshold>=1,'invalid archive subtree limit')
    routes=sorted({k for k,_,_ in covers.rows})
    meta=bytearray(varint(threshold)+varint(len(routes)))
    meta+=b''.join(k.to_bytes(32,'big') for k in routes)
    groups={k:[] for k in routes}
    for k,p,_ in covers.rows:
        groups[k].append(p)
    for k in routes:
        pos=0
        meta.extend(varint(len(groups[k])))
        for p in groups[k]:
            meta.extend(varint(p-pos));pos=p
    meta+=varint(len(covers.bands))
    table={};pool=bytearray()
    for band,layout in zip(covers.bands,covers.layouts,strict=True):
        meta.extend(band.wire())
        def emit(node,parent_large):
            if node is None or node.left is None:
                return
            if parent_large:
                value=node.digest
                if value not in table:
                    table[value]=len(table);pool.extend(value)
                meta.extend(varint(table[value]))
            if node.count>threshold:
                emit(node.left,True);emit(node.right,True)
        emit(layout.root,False)
    compressed=zstandard.ZstdCompressor(level=3).compress(meta)
    return b'CVfile01'+len(compressed).to_bytes(8,'big')+compressed+pool


class OldTree:
    selected=Layout.selected
    def __init__(self,band,indices,archive,reader,hashes):
        self.band=band;self.count=band.count;self.archive=archive
        self.indices=indices
        self.keys=[archive.keys[i] for i in indices]
        self.lookup={}
        for address in traversal(self.count,archive.threshold):
            i=natural(reader)
            require((i+1)*32<=len(hashes),'missing archived native digest')
            self.lookup[address]=hashes[32*i:32*(i+1)]
        self.hashes=0

    def prove(self,questions,raw,*,positive_only=False):
        targets,outputs=self.selected(questions,self.band.size,positive_only)
        emitted=[]
        self.hashes=0
        def subroot(start,n,limits):
            hit=self.lookup.get((start,n))
            if hit is not None:
                return hit
            if n==1:
                return self.archive.leaves[self.indices[start]]
            m,l,r=optimal_split(*limits,n)
            self.hashes+=1
            return branch(m,subroot(start,m,l),n-m,subroot(start+m,n-m,r))
        def visit(start,n,lo,hi,limits):
            if lo==hi:
                emitted.append([0,n,subroot(start,n,limits)])
            elif n==1:
                k,p=self.keys[start]
                emitted.append([1,k.to_bytes(32,'big'),p,self.archive.raw[p]])
            else:
                m,l,r=optimal_split(*limits,n)
                split=bisect_left(targets,start+m,lo,hi)
                emitted.append(2)
                visit(start,m,lo,split,l);visit(start+m,n-m,split,hi,r)
        if targets:
            visit(0,self.count,0,len(targets),(exact_height(self.count),)*3)
        return [b'BHposit1' if positive_only else b'BHquery1',emitted,[raw[p] for p in outputs]]


class Restored:
    pass


def load(file,raw,pin,*,terminal_size):
    require(sha256(file).digest()==pin and len(file)>=16 and file[:8]==b'CVfile01','changed historical cover file')
    n=int.from_bytes(file[8:16],'big')
    require(16+n<=len(file) and (len(file)-16-n)%32==0,'wrong stored digest width')
    reader=Reader(zstandard.ZstdDecompressor().decompress(file[16:16+n]))
    pool=file[16+n:]
    a=Restored()
    a.threshold=natural(reader)
    require(a.threshold>0,'invalid archived range limit')
    routes=[reader.number(32) for _ in range(natural(reader))]
    require(all(a<b for a,b in zip(routes,routes[1:])),'changed route order')
    a.keys=[]
    for k in routes:
        p=0
        count=natural(reader)
        require(count>0,'unused archived route')
        for j in range(count):
            delta=natural(reader)
            require(delta or not j,'duplicate occurrence')
            p+=delta
            require(p<terminal_size<=len(raw),'inconsistent raw store')
            a.keys.append((k,p))
    a.raw={p:TreeHash.leaf(raw[p]) for p in {p for _,p in a.keys}}
    a.leaves=[occurrence(k,p,a.raw[p]) for k,p in a.keys]
    _,expected=schedule(a.keys,terminal_size)
    require(natural(reader)==len(expected),'changed original band count')
    a.catalogue=Directory(TreeHash,True);a.layouts=[];a.stops=[];a.bands=[]
    # Each immutable occurrence enters a band-specific order once per band containing it.
    # The linked-list compiler avoids scanning the terminal corpus once per old view.
    size=len(a.keys)
    order=sorted(range(size),key=lambda i:(a.keys[i][1],i))
    before=[i-1 for i in range(size)];after=[i+1 for i in range(size)]
    pending=[];first=0;active=size
    for _,_,_,count in reversed(expected):
        while active>count:
            active-=1;i=order[active];l=before[i];r=after[i]
            if l<0:
                first=r
            else:
                after[l]=r
            if r<size:
                before[r]=l
        indices=[]
        i=first
        while i<size:
            indices.append(i);i=after[i]
        pending.append(indices)
    for geometry,indices in zip(expected,reversed(pending),strict=True):
        band=Band.parse(reader.take(64))
        require((band.first,band.size,band.lower,band.count)==geometry,'changed covering interval')
        a.catalogue.append_leaf(band.leaf());a.bands.append(band);a.stops.append(band.size)
        a.layouts.append(OldTree(band,indices,a,reader,pool))
    reader.done()
    return a
