"""Build a packet transition witness and open original checkpoints with a certified later state."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import compact_packet_directory as compact
import packet_directory as pd
import packet_runs as runs
from ct_balance_log import SourceArchive, State, increment_bytes, profile as directory_code, route
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_typed_belt import Stream,original_root
from vindex_history import window


def mapping(profile,state):
    require(profile.width==256,"the source mapper uses 256-bit routed keys")
    tag = sha256(b"PDPARAM1"+profile.encode()).digest()
    return tag+state.encode()+bytes(24)


def directory_state(profile,state):
    if state.size==0 and state.mapping==bytes(128):
        return pd.GENESIS
    raw = state.mapping
    pending = runs.Queue(int.from_bytes(raw[32:40],"big"),raw[40:72])
    pending.check(profile.geometry.limit)
    result = pd.State(pending,raw[72:104])
    require(mapping(profile,result)==raw,"wrong packet parameters or malformed directory state")
    return result


def carry_bytes(tape,carry):
    if carry is not None:
        tape.extend(carry.rest)
        for group in carry.consumed:
            for row in group:
                tape.extend(row.encode())
        for i in carry.order:
            tape.extend(pack(">I",i))


def call_bytes(tape,call):
    tape.extend(b"\0" if call.old is None else call.old.encode())
    body = call.body
    if type(body) is pd.Terminal:
        for increment in body.increments:
            tape.extend(increment_bytes(increment))
        return
    tape.extend(pack(">H",len(body.old)))
    for slot,cell in body.old:
        tape.extend(pack(">H",slot)+cell.queue.encode()+cell.target)
    children = iter(body.dispatches)
    item = next(children,None)
    for i,carry in enumerate(body.carries):
        carry_bytes(tape,carry)
        if item is not None and item[0]==i:
            call_bytes(tape,item[1])
            item = next(children,None)
    require(item is None,"unsent child invocation")


@dataclass(frozen=True, slots=True)
class Evidence:
    bridge: object
    consistency: tuple
    index: pd.Evidence
    payloads: tuple


class Archive(SourceArchive):
    def __init__(self,bits,bases,policy):
        self.profile = pd.Profile(256,bits,runs.Geometry.make(bases))
        require(len(bases)<=16 and self.profile.geometry.limit <= 1 << 20,"packet guest capacity exceeded")
        self.code = directory_code(bits,False,packet=True)
        self.index = compact.Archive(self.profile)
        super().__init__(policy)

    def prepare(self,records,labels,source):
        before,tape,local,keys = self.source_batch(records,labels,source)
        g = self.profile.geometry
        tape.append(len(g.bases))
        for a in g.bases:
            tape.extend(pack(">I",a))
        arrivals = [[] for _ in local.hashes]
        for key in keys:
            k = route(key)
            for i in local.positions[key]:
                arrivals[i].append(k)
        for i,items in enumerate(arrivals):
            for k in items:
                witness = self.index.add(runs.Row(k,before.size+i,local.hashes[i]))
                carry_bytes(tape,witness.carry)
                if witness.batch is not None:
                    call_bytes(tape,witness.batch)
        self.state = State(len(self.records),self.belt.root,mapping(self.profile,self.index.state))
        return bytes(tape),before,self.state

    def evidence(self,pin,key,low,high,latest):
        window(0,pin,low,high,latest)
        require(pin <= self.state.size, "future original")
        k = route(key)
        index = self.index.open(k,low,high,latest)
        rows = compact.read(self.profile,self.index.state,self.state.size,k,low,high,latest,index)
        return Evidence(self.belt.bridge(),consistency_path(self.raw.at(self.state.size),pin),index,
                        tuple(self.records[v.position] for v in rows))


def read(profile,state,pin,original,key,low,high,latest,evidence):
    """state is independently verified by the pinned source/step argument chain."""
    window(0,pin,low,high,latest)
    require(type(state) is State and pin<=state.size and type(evidence) is Evidence and
            type(evidence.payloads) is tuple,"invalid historical packet")
    state.encode()
    raw = original_root(Stream.RAW,state.size,state.raw,evidence.bridge)
    verify_consistency(pin,state.size,original,raw,evidence.consistency)
    rows = compact.read(profile,directory_state(profile,state),state.size,route(key),low,high,latest,evidence.index)
    require(len(rows)==len(evidence.payloads),"missing original records")
    output = []
    for row,record in zip(rows,evidence.payloads,strict=True):
        require(type(record) is bytes and TreeHash.leaf(record)==row.value,"original payload digest differs")
        output.append((row.position,record))
    return tuple(output)
