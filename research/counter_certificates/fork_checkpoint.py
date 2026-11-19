"""Bind ordinary halted source-prefix receipts and directory states over exactly the same block history."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import checkpoint_service as svc
from ct_semantic_index import verified_journal
from packed_digit_runs import require
from vindex_history import digest


EMPTY_CHAIN=sha256(b"CPCHAIN0").digest()


def append(chain,manifest):
    require(digest(chain) and len(manifest)==124 and manifest[:8]==b"CPSRC001","invalid source-chain input")
    return sha256(b"CPCHAIN1"+chain+manifest).digest()


def source_journal(policy,size,count,chain):
    require(digest(policy) and digest(chain),"invalid source chain")
    return b"CPCARRY1"+policy+pack(">QI",size,count)+chain


@dataclass(frozen=True,slots=True)
class Prefix:
    state:svc.State
    epoch:int
    chain:bytes


def root(image,policy,mode,end):
    require(digest(image) and digest(policy) and digest(end.chain),"invalid public prefix")
    return b"CPFCERT1"+image+policy+bytes([mode])+end.state.encode()+pack(">I",end.epoch)+end.chain


def tape(image,mode,old,changes):
    data=bytearray(b"CPFIN001"+image+bytes([mode])+old.state.encode()+pack(">I",old.epoch)+old.chain+pack(">I",len(changes)))
    for change in changes:
        data.extend(pack(">I",len(change))+change)
    return bytes(data)


def certified(host,image,receipt,policy,mode):
    body=verified_journal(host,image,receipt)
    require(len(body)==181 and body[:73]==b"CPFCERT1"+bytes.fromhex(image)+policy+bytes([mode]),"wrong prefix identity")
    return Prefix(svc.State.decode(body[73:145]),int.from_bytes(body[145:149],"big"),body[149:])
