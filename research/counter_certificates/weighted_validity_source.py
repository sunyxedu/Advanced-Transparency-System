"""License a static, workload-weighted layout while preserving the original root and each birth deadline."""

from dataclasses import replace
from struct import pack

from monotone_graph import Reader,field
from packed_digit_runs import require
from validity_code_lengths import CodeGeometry
import validity_source as source


def transfer(base,original,table,extra):
    body=b''.join(obj.digest()+bytes([length]) for obj,length in zip(table.objects,table.lengths,strict=True))
    data=b'AVwgin01'+base+field(original)+bytes([extra])+body
    claim=(b'AVwgt001'+base+field(original)+bytes([extra,len(table.hist)])+
           b''.join(pack('>Q',v) for v in table.hist)+table.root)
    return data,claim


def bind(kind,trust,base,bh,issuer,notes,requests,parts,journal,*,extra):
    r=Reader(journal)
    require(r.take(8)==b'AVwgt001' and r.take(32)==base,'unapproved validity source')
    original=r.take(r.number(4))
    state=source.bind(kind,trust,bh,issuer,notes,requests,parts,original)
    require(state.uniform is False and r.number(1)==extra,'different historical bound')
    size=r.number(1)
    require(1<=size<=64,'invalid certified histogram')
    shape=CodeGeometry([r.number(8) for i in range(size)])
    require(shape.count==state.count,'different certified table length')
    root=r.take(32);r.done()
    return replace(state,root=root,uniform=shape)
