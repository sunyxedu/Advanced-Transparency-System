"""Authenticate a directory and its original source with two independently resolved prefix receipts."""

from dataclasses import dataclass
from struct import pack

import checkpoint_service as service
from ct_semantic_index import verified_journal
from packed_digit_runs import require
from vindex_history import digest


@dataclass(frozen=True, slots=True)
class Head:
    size: int
    raw: bytes
    epochs: int
    directory_journal: bytes
    state: service.State | None


def joined(source, view, policy, mode):
    require(digest(policy) and type(source) is bytes and len(source)==84 and source[:40]==b"CPCARRY1"+policy,
            "wrong original source policy")
    size=int.from_bytes(source[40:48],"big")
    epochs=int.from_bytes(source[48:52],"big")
    require(0<epochs<=size and type(view) is bytes and view.startswith(b"CPVIEW01"+source),
            "source and directory certify different manifest prefixes")
    inner=view[92:]
    require(len(inner)>=117 and inner[8:40]==policy and int.from_bytes(inner[41:49],"big")==size,
            "different directory policy or original size")
    if mode in (8,10):
        require(inner[:8]==b"MSQLIVE1" and inner[40]==(2 if mode==8 else 1) and len(inner)>=121,
                "wrong reference directory")
        boundaries=int.from_bytes(inner[81:85],"big")
        norm=int.from_bytes(inner[117:121],"big")
        require(epochs<=boundaries<=size and len(inner)==121+32*norm.bit_count(),"incorrect reference forest")
        state=None
    else:
        require(mode in (4,5,6,7,9) and len(inner)==117 and inner[:8]==b"CPLIVE01" and inner[40]==mode
                and int.from_bytes(inner[113:117],"big")==epochs,"wrong directory endpoint")
        state=service.State.decode(inner[41:113])
    return Head(size,inner[49:81],epochs,inner,state)


def certified(host, source_image, view_image, source_receipt, view_receipt, policy, mode):
    source=verified_journal(host,source_image,source_receipt)
    view=verified_journal(host,view_image,view_receipt)
    return joined(source,view,policy,mode)


def frame(manifest, mode, delta):
    return (b"CPVWFR01"+manifest.policy+bytes([mode])+pack(">QQI",manifest.base,manifest.count,len(manifest.rows))
            +b"".join(manifest.roots)+manifest.entries()+delta)


def session_input(frames):
    require(frames,"empty directory publication")
    body=bytearray()
    for i,value in enumerate(frames):
        body.extend(pack(">II",len(value),0))
        body.extend(value)
        body.append(int(i+1<len(frames)))
    return bytes(body)
