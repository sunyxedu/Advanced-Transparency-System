"""Build a packet transition witness and open original checkpoints with a certified later state."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import compact_packet_directory as compact
import packet_cups
import packet_fragments
import packet_priority
import packet_directory as pd
import packet_runs as runs
from ct_balance_log import SourceArchive, State, increment_bytes, profile as directory_code, route
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import key_bytes
from ct_certified_service import OriginalRange,replay
from packed_digit_runs import require
from peak_endpoints import mask_bytes
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_typed_belt import Stream,original_root
from vindex_history import window


def mapping(profile,state):
    require(profile.width==256,"the source mapper uses 256-bit routed keys")
    domain = b"PDFILT01" if profile.filters else b"PDSPLCE1" if profile.splice else b"PDROOTB1" if profile.block_root else b"PDGREED1" if profile.greedy else b"PDPARAM1"
    if profile.priority:
        domain=b"PDSEGQ01" if profile.segments else b"PDCHNQ01" if profile.chain else b"PDRCNT01"
    flag=bytes([int(profile.filters is not None)]) if profile.priority else b""
    tag = sha256(domain+profile.encode()+flag+(profile.filters.encode() if profile.filters else b"")).digest()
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
    is_cut=type(body) is packet_priority.Batch
    scheduled=is_cut or type(body) is packet_cups.Batch
    if is_cut:
        tape.extend(mask_bytes(body.bitmap)+mask_bytes(body.counts)+pack(">H",65535 if body.chosen is None else body.chosen))
        pairs=((None,c) for c in body.old)
    else:
        tape.extend(pack(">H",len(body.old)))
        pairs=body.old
    for slot,cell in pairs:
        if slot is not None:
            tape.extend(pack(">H",slot))
        tape.extend(cell.queue.encode()+cell.target)
        if scheduled:
            tape.extend(pack(">H",len(cell.ready))+b"".join(cell.ready))
            for bitmap in cell.filters:
                tape.extend(pack(">Q",bitmap))
    if is_cut:
        tape.extend(pack(">H",len(body.siblings))+b"".join(body.siblings))
    if scheduled:
        for carry in body.carries:
            carry_bytes(tape,carry)
        if body.merge is not None:
            for group in body.merge.groups:
                if type(body.merge) is packet_fragments.Merge:
                    tape.extend(pack(">I",len(group)))
                for row in group:
                    tape.extend(row.encode())
            for i in body.merge.order:
                tape.extend(pack(">I",i))
            call_bytes(tape,body.child)
        return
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
    def __init__(self,bits,bases,policy,*,greedy=False,block_root=False,splice=False,fuse=False,filters=None,priority=False,chain=False):
        self.profile = pd.Profile(256,bits,runs.Geometry.make(bases),greedy,block_root,splice,fuse,filters,priority,chain)
        require(len(bases)<=16 and self.profile.geometry.limit <= 1 << 20,"packet guest capacity exceeded")
        self.code = directory_code(bits,False,packet=True,greedy=greedy,block_root=block_root)
        if splice:
            self.code = bytes([(0xd0 if chain else 0xb0 if priority else 0x90 if filters else 0x70 if fuse else 0x60)|bits])
        self.index = compact.Archive(self.profile)
        super().__init__(policy)

    def prepare(self,records,labels,source):
        before,tape,local,keys = self.source_batch(records,labels,source)
        g = self.profile.geometry
        tape.append(len(g.bases))
        for a in g.bases:
            tape.extend(pack(">I",a))
        if self.profile.priority:
            tape.append(int(self.profile.filters is not None))
        if self.profile.filters:
            tape.extend(self.profile.filters.encode())
        arrivals = [[] for _ in local.hashes]
        for key in keys:
            k = route(key)
            for i in local.positions[key]:
                arrivals[i].append(k)
        pending = []
        def send():
            order,call = self.index.add_block(pending)
            for rank in order:
                tape.extend(pack(">I",rank))
            call_bytes(tape,call)
            pending.clear()
        for i,items in enumerate(arrivals):
            for k in items:
                row = runs.Row(k,before.size+i,local.hashes[i])
                if self.profile.block_root:
                    pending.append(row)
                    if len(pending)==g.limit:
                        send()
                else:
                    witness = self.index.add(row)
                    carry_bytes(tape,witness.carry)
                    if witness.batch is not None:
                        call_bytes(tape,witness.batch)
        if pending:
            send()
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


@dataclass(frozen=True, slots=True)
class NewerPin:
    bridge: object
    consistency: tuple
    covered: Evidence | None
    tail: OriginalRange | None


def evidence_during_proving(settled, raw_tree, records, labels, pin, key, low, high, latest):
    """raw_tree can extend past the available semantic receipt. labels only help choose a witness."""
    window(0,pin,low,high,latest)
    m = settled.state.size
    if pin<=m:
        return settled.evidence(pin,key,low,high,latest)
    cut = raw_tree.at(pin)
    first,stop = max(low,m),high
    tail = None
    skip = False
    if first<stop:
        hidden = []
        visit(pin,[(first,stop)],lambda i,n:hidden.append(cut.subroot(i,n)),lambda i:None,lambda a,b:None)
        tail = OriginalRange(first,tuple(records[first:stop]),tuple(hidden))
        skip = latest and any(key in labels[i] for i in range(first,stop))
    covered = None
    if not skip and low<min(m,high):
        covered = settled.evidence(m,key,low,min(high,m),latest)
    return NewerPin(settled.belt.bridge(),consistency_path(cut,m),covered,tail)


def read_during_proving(profile,state,pin,original,key,low,high,latest,evidence,project,*,read_settled=read):
    """The reader configures project to the same policy ID pinned by the source proof image."""
    window(0,pin,low,high,latest)
    require(type(state) is State and key_bytes(key),"invalid cutoff state or application key")
    if pin<=state.size:
        return read_settled(profile,state,pin,original,key,low,high,latest,evidence)
    require(type(evidence) is NewerPin, "missing evidence beyond the settled prefix")
    state.encode()
    old = original_root(Stream.RAW,state.size,state.raw,evidence.bridge)
    verify_consistency(state.size,pin,old,original,evidence.consistency)
    first = max(low,state.size)
    tail = ()
    if first<high:
        tail = replay(pin,original,key,first,high,evidence.tail,project)
    else:
        require(evidence.tail is None,"unexpected raw suffix evidence")
    covered = ()
    end = min(high,state.size)
    if low<end and not (latest and tail):
        covered = read_settled(profile,state,state.size,old,key,low,end,latest,evidence.covered)
    else:
        require(evidence.covered is None,"unexpected settled-prefix evidence")
    rows = covered + tail
    return rows[-1:] if latest else rows
