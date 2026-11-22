"""Separate page edits, changed-word payloads and native digests before lossless transport; recover the exact SDK witness."""

from struct import pack
import external_prefix_caps as caps
from compact_manifest_projection import natural
from compact_snapshot_hash import put_points,get_points
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require


TAG=b'LSpatch1'


def encode(wire):
    r=Reader(wire);le=lambda w:int.from_bytes(r.take(w),'little')
    root=r.take(32);count=le(8);head=bytearray(varint(count));bodies=bytearray();prior=-1
    for _ in range(count):
        page,op=le(4),le(4);require(page>prior and op<=2,'incorrect native page table')
        head.extend(varint(page-prior-1)+bytes([op]));prior=page
        if op==1:
            n=le(8);require(0<n<=256,'invalid original word count');coords=[]
            for j in range(n):coords.append(le(1));bodies.extend(r.take(4))
            loc=put_points(coords);head.extend(varint(len(loc))+loc)
        elif op==2:
            require(le(8)==1024,'wrong original native page size');bodies.extend(r.take(1024))
    unknown=le(8);head.extend(varint(unknown));nodes=bytearray();digests=bytearray()
    for _ in range(unknown):nodes.extend(varint(le(4)));digests.extend(r.take(32))
    r.done();return TAG+caps.encode([root,bytes(head),bytes(bodies),bytes(nodes),bytes(digests)])


def decode(wire):
    require(wire[:8]==TAG,'wrong original page encoding');root,hh,values,nn,ds=caps.decode(wire[8:])
    require(type(root) is bytes and len(root)==32,'unknown native state root')
    h=Reader(hh);v=Reader(values);nodes=Reader(nn);d=Reader(ds)
    count=natural(h);require(count<=len(hh)//2 and count<=1<<22,'invalid native page count')
    out=bytearray(root+pack('<Q',count));last=-1
    for _ in range(count):
        last+=1+natural(h);op=h.number(1);require(last<1<<22 and op<=2,'invalid compacted page update')
        out.extend(pack('<II',last,op))
        if op==1:
            sub=Reader(h.take(natural(h)));coords=get_points(sub,256,256);sub.done()
            out.extend(pack('<Q',len(coords)))
            for j in coords:out.extend(bytes([j])+v.take(4))
        elif op==2:out.extend(pack('<Q',1024)+v.take(1024))
    n=natural(h);require(n<=1<<22 and len(ds)==32*n,'incorrect native opaque forest')
    out.extend(pack('<Q',n))
    for _ in range(n):
        j=natural(nodes);require(0<j<1<<23,'invalid original native opaque node')
        out.extend(pack('<I',j)+d.take(32))
    h.done();v.done();nodes.done();d.done()
    return bytes(out)
