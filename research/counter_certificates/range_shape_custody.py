"""Bind certified point/range guarantees to the old signed issuer and its unmodified sorted leaves."""

from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader,field
from packed_digit_runs import require
from pascal_source_native import Approved
from snapshot_hash_archive import Head


def shape_tape(root):
    ops=[]
    def visit(node):
        if node.left is None:
            ops.append(0)
        else:
            visit(node.left);visit(node.right);ops.append(1)
    if root is not None:
        visit(root)
    raw=bytearray((len(ops)+7)//8)
    for i,b in enumerate(ops):
        raw[i//8]|=b<<(7-i%8)
    return bytes(raw)


def fees(layout):
    directions=layout.directions()
    return (max((l+r for l,r in directions),default=0),max((l for l,r in directions),default=0),
            max((r for l,r in directions),default=0),layout.worst_interval()[0])


def make(bh_image,claim,before,leaves,layout):
    payload=b'QSinpt01'+bh_image+field(claim)+before+shape_tape(layout.root)+b''.join(leaves)
    expected=b'QSshape1'+bh_image+sha256(claim).digest()+pack('>Q',len(leaves))+layout.digest+pack('>IIII',*fees(layout))
    return payload,expected


def approve(kind,trust,image,bh_image,native_image,host,notes,envelope):
    require(type(envelope) is list and len(envelope)==5 and envelope[0]==b'QSctx001','wrong range shape context')
    _,receipt,claim,prior,signed=envelope
    with TemporaryDirectory() as home:
        path=Path(home)/'shape.receipt'
        path.write_bytes(receipt)
        result=verified_journal(host,image,path)
    r=Reader(result)
    require(r.take(8)==b'QSshape1' and r.take(32)==bytes.fromhex(bh_image) and r.take(32)==sha256(claim).digest(),
            'unapproved original range source')
    n=r.number(8);root=r.take(32);metrics=tuple(r.number(4) for _ in range(4))
    r.done()
    old=flat.bind(kind,trust,native_image,prior,claim,caps.decode(signed),notes)
    require(old.anchor.last.count==n,'different anchored range count')
    return Approved(old,Head(old.anchor.last.size,n,root,-1)),metrics
