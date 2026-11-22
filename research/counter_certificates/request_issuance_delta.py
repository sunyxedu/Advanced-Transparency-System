"""Recreate original BI issuance proof preimages from untrusted request fields that the native history will authenticate."""

from checkpoint_service import State
from compact_snapshot_hash import get_points,put_points
from ct_semantic_index import varint
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
import shared_native_histories as histories
from vindex_history import digest,uint


TAG=b'LPcuts01'


def retained_fields(q):
    best={};aux={}
    for i,n,h,_,_,_,_,v in q:
        require(uint(i) and uint(n) and digest(h) and digest(v) and aux.setdefault(i,v)==v,'inconsistent asserted map at original issuance')
        if i not in best or n>best[i][0]:best[i]=n,h
        if best[i][0]==n:require(best[i][1]==h,'conflicting asserted original raw prefix')
    return best,aux


def transform(proof,ids,last,q,*,encode):
    old=sorted({i for i in ids if 0<i<last});best,aux=retained_fields(q)
    r=Reader(proof)
    if encode:
        require(r.take(8)==b'SWbin001','different original catalogue format')
        choices=set();pieces=bytearray()
        for j,i in enumerate(old):
            v=State.decode(r.take(72));clock=r.take(32)
            if best.get(i)==(v.size,v.raw):choices.add(j)
            else:pieces.extend(v.size.to_bytes(8,'big')+v.raw)
            if i in aux:require(v.mapping==aux[i],'wrong putative original application pin')
            else:pieces.extend(v.mapping)
            pieces.extend(clock)
        if len(choices)==len(old):mode=b'\0'
        else:
            bits=put_points(sorted(choices)) if choices else b''
            mode=b'\1'+varint(len(bits))+bits
        return TAG+mode+pieces+r.take(len(r.data)-r.at)
    require(r.take(8)==TAG,'unknown query-conditioned original issuance proof')
    mode=r.number(1)
    if mode==0:choices=set(range(len(old)))
    else:
        from compact_manifest_projection import natural
        require(mode==1,'unknown old prefix mode')
        s=Reader(r.take(natural(r)));choices=set(get_points(s,len(old),len(old))) if s.data else set();s.done()
    pieces=bytearray(b'SWbin001')
    for j,i in enumerate(old):
        if j in choices:
            require(i in best,'a requested raw endpoint cannot be inferred')
            size,h=best[i]
        else:size,h=r.number(8),r.take(32)
        mapping=aux[i] if i in aux else r.take(32)
        pieces.extend(State(size,h,mapping).encode()+r.take(32))
    return bytes(pieces)+r.take(len(r.data)-r.at)


def packet(tag,packet,last,q,*,encode):
    if tag==b'LPknownD':
        body=caps.decode(packet)
        require(len(body)==4 and body[0] in (b'RBviews1',b'RBviews2'),'wrong ordinary directory witness')
        ids={row[0] for row in q}
        return caps.encode([body[0],transform(body[1],ids,last,q,encode=encode),*body[2:]])
    require(tag==b'LPknownH' and type(packet) is list and len(packet)==9 and packet[0]==b'Fhistory','wrong original key history')
    ks=sorted(histories.tasks(q));covers=histories.decode_covers(packet[1],ks,last)
    ids={last,*(row[0] for row in q),*covers.values()}
    return [*packet[:2],transform(packet[2],ids,last,q,encode=encode),*packet[3:]]
