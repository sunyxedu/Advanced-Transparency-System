"""Exact dense control for joint cutoff projections, sharing authenticated raw hashes across all original key groups."""

from bisect import bisect_left,bisect_right
from struct import pack

import compact_manifest_projection as compact
from ct_semantic_index import varint
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
from shared_manifest_source import stored_frame
import source_cut_batch as batch


def _points(node):
    if node.children is None:
        yield node.ref.first
    else:
        for child in node.children:yield from _points(child)


def _boundaries(cuts,support):return sorted({*cuts,*support,*(v+1 for v in support)})


def evidence(archive,journal,cuts):
    ends=[v.size for v in archive.views['ordinary'][1:]]
    cuts=tuple(cuts);batch._cuts(cuts,ends[-1])
    out=bytearray(b'BUdense1'+archive.trust.raw_image+journal+pack('>I',len(cuts))+b''.join(pack('>Q',v) for v in cuts))
    tree=archive.tree.at(ends[-1]);base=0
    for i,end in enumerate(ends,1):
        here=cuts[bisect_right(cuts,base):bisect_left(cuts,end)]
        header,handles=stored_frame(archive,i-1,base,end,rows=bool(here))
        out.extend(pack('>II',header.count,header.groups))
        positions={(i,k):tuple(_points(v)) for k,v in handles}
        support=sorted({p for ps in positions.values() for p in ps})
        if here:
            out.extend(varint(len(support)))
            for p,previous in zip(support,[base-1,*support],strict=False):out.extend(varint(p-1-previous))
        p=base
        def emit(a,w):
            h=tree.subroot(a,w);out.extend(h);return h
        boundaries=_boundaries(here,support)
        for w in aligned_widths(base,end):
            batch._raw(p,w,boundaries,{},emit);p+=w
        if here:
            pool=compact.Pool([],{},dict((p,tree.subroot(p,1)) for p in support))
            out.extend(compact.put_rows(pool,base,[(k,v.ref) for k,v in handles],i,positions,set(positions)))
        else:out.extend(header.names)
        base=end
    return bytes(out)


def normalize(image,journal,packet):
    """Compile a full shared-hash disclosure to the independent joint source verifier's canonical input."""
    r=Reader(packet);require(r.take(8)==b'BUdense1' and r.take(32)==image and r.take(84)==journal,'different original source')
    count=r.number(4);require(count<=len(r.data)//8,'invalid cutoff count')
    cuts=tuple(r.number(8) for _ in range(count))
    end=int.from_bytes(journal[40:48],'big')
    batch._cuts(cuts,end)
    out=bytearray(b'BUinput1'+image+journal+pack('>I',count)+b''.join(pack('>Q',v) for v in cuts))
    base=0
    for i in range(1,1+int.from_bytes(journal[48:52],'big')):
        n,terms=r.number(4),r.number(4);stop=base+n
        require(0<n<=1<<20 and stop<=end,'bad frame size')
        out.extend(pack('>II',n,terms))
        here=cuts[bisect_right(cuts,base):bisect_left(cuts,stop)]
        support=[]
        if here:
            k=compact.natural(r);require(k<=n,'too many support positions')
            for _ in range(k):
                p=(support[-1]+1 if support else base)+compact.natural(r)
                require(p<stop,'position beyond the source frame');support.append(p)
        raw={};p=base
        bounds=_boundaries(here,support)
        def send(a,w):
            h=raw[a,w];out.extend(h);return h
        for w in aligned_widths(base,stop):
            batch._raw(p,w,bounds,raw,lambda a,w:r.take(32))
            batch._raw(p,w,here,{},send);p+=w
        if here:
            pool=compact.Pool([],{},dict((p,raw[p,1]) for p in support))
            rows,expanded=compact.get_rows(pool,base,n,terms,i,r)
            require(len(expanded)==terms and {p for v in expanded.values() for p in v}==set(support),'incomplete original key occurrences')
            for key,ref in rows:
                tree=hist.Group()
                for p in expanded[i,key]:tree.append(hist.Node.single(p,raw[p,1]))
                node=tree.root();require(node.ref==ref,'different original group')
                out.extend(key.to_bytes(32,'big')+pack('>QQQ',ref.first,ref.last,ref.count))
                batch._put_group(out,node,here)
        else:out.extend(r.take(32))
        base=stop
    r.done();require(base==end,'uncovered original source')
    return bytes(out)
