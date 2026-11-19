"""The same exact historic posting-segment relation over packet and conventional binary directories."""

from dataclasses import dataclass
from struct import pack

import compact_packet_directory as compact
import packet_directory as pd
import packet_runs as runs
import packet_segments as segments
from balance_radix import Head,wrapped_digest
from ct_balance_log import Posting,SourceArchive,State,increment_bytes,route
from ct_cold_disclosure import TreeHash
from ct_packet_log import call_bytes,directory_state,mapping
from ct_semantic_index import bound_leaf,direct_opening,key_bytes
from joint_binary_map import JointDirectory,encode_cut
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_typed_belt import Stream,original_root
from single_posting_merkle import Directory,EMPTY,Path
from vindex_history import window


@dataclass(frozen=True,slots=True)
class Scheme:
    packet: pd.Profile | None
    joint: bool


@dataclass(frozen=True,slots=True)
class Binary:
    path: Path
    posting: pd.Found | None


@dataclass(frozen=True,slots=True)
class Evidence:
    bridge: object
    consistency: tuple
    history: segments.Window
    payloads: tuple


def marker_read(scheme,state,key,lo,hi,latest,proof):
    size=2*state.size
    if scheme.packet is not None:
        return compact.read(scheme.packet,directory_state(scheme.packet,state),size,key,lo,hi,latest,proof)
    require(type(proof) is Binary and type(proof.path) is Path,"invalid binary segment lookup")
    root=EMPTY if state.mapping==bytes(128) else state.mapping[:32]
    require((root==EMPTY and state.mapping==bytes(128)) or root!=EMPTY and wrapped_digest(root)==state.mapping,
            "invalid binary segment root")
    head=proof.path.open(root,key)
    if head is None:
        require(proof.posting is None,"unexpected segment postings")
        return ()
    return pd.finalized(size,key,lo,hi,latest,pd.head_root(head),proof.posting)


class Archive(SourceArchive):
    def __init__(self,bits,bases,policy,*,kind="packet",filters=None):
        require(kind in ("packet","single","joint"),"unknown segment directory")
        super().__init__(policy)
        self.books={}
        if kind=="packet":
            p=pd.Profile(256,bits,runs.Geometry.make(bases),True,True,True,True,filters,True,True,True)
            require(1<=bits<=8 and p.geometry.limit<=1<<20,"unsupported segment packet dimensions")
            self.profile=Scheme(p,False)
            self.directory=compact.Archive(p)
            self.code=bytes([0xe0|bits])
        else:
            self.profile=Scheme(None,kind=="joint")
            self.directory=JointDirectory() if self.profile.joint else Directory()
            self.code=b"\x24" if self.profile.joint else b"\x23"

    def prepare(self,records,labels,source):
        before,tape,local,keys=self.source_batch(records,labels,source)
        updates=[]
        for key in keys:
            numeric=route(key)
            pos=[before.size+i for i in local.positions[key]]
            seg=segments.Segment(numeric,pos,[self.hashes[i] for i in pos])
            if numeric not in self.books:
                self.books[numeric]=segments.Book()
            self.books[numeric].append(seg)
            updates.append(seg.marker)
        p=self.profile.packet
        if p is not None:
            tape.append(len(p.geometry.bases))
            for base in p.geometry.bases:
                tape.extend(pack(">I",base))
            tape.append(int(p.filters is not None))
            if p.filters:
                tape.extend(p.filters.encode())
            for i in range(0,len(updates),p.geometry.limit):
                order,call=self.directory.add_block(updates[i:i+p.geometry.limit])
                for rank in order:
                    tape.extend(pack(">I",rank))
                call_bytes(tape,call)
            sealed=mapping(p,self.directory.state)
        else:
            changes,delayed={},bytearray()
            for mark in updates:
                posting=self.postings.get(mark.key)
                if posting is None:
                    posting=self.postings[mark.key]=Posting()
                posting.positions.append(mark.position)
                inc=posting.belt.append_leaf(bound_leaf(mark.position,mark.value))
                head=Head(mark.position+1,len(posting.positions),posting.belt.root)
                if self.profile.joint:
                    changes[mark.key]=head
                    delayed.extend(increment_bytes(inc))
                else:
                    tape.extend(self.directory.put(mark.key,head).encode())
                    tape.extend(increment_bytes(inc))
            if self.profile.joint and changes:
                encode_cut(self.directory.put_batch(changes),tape)
                tape.extend(delayed)
            sealed=bytes(128) if self.directory.root==EMPTY else wrapped_digest(self.directory.root)
        self.state=State(len(self.records),self.belt.root,sealed)
        return bytes(tape),before,self.state

    def marker_proof(self,key,lo,hi,latest):
        if self.profile.packet is not None:
            return self.directory.open(key,lo,hi,latest)
        posting=self.postings.get(key)
        found=None
        if posting is not None:
            pos=posting.positions
            opening,left,right=direct_opening(pos,posting.tree.at(len(pos)).subroot,lo,hi,latest)
            found=pd.Found(Head(pos[-1]+1,len(pos),posting.belt.root),posting.belt.bridge(),opening,
                           tuple(x.marker.value for x in self.books[key].segments[left:right]))
        return Binary(self.directory.open(key),found)

    def evidence(self,pin,key,low,high,latest):
        window(0,pin,low,high,latest)
        require(pin<=self.state.size,"future segmented pin")
        k=route(key)
        book=self.books.get(k)
        if book is None:
            book=segments.Book()
        history=book.evidence(self.state.size,low,high,latest,lambda a,b,last:self.marker_proof(k,a,b,last))
        checked=segments.query(self.state.size,k,low,high,latest,history,
                               lambda a,b,last,proof:marker_read(self.profile,self.state,k,a,b,last,proof))
        return Evidence(self.belt.bridge(),consistency_path(self.raw.at(self.state.size),pin),history,
                        tuple(self.records[i] for i,_ in checked))


def read(profile,state,pin,original,key,low,high,latest,evidence):
    window(0,pin,low,high,latest)
    require(type(profile) is Scheme and type(state) is State and type(evidence) is Evidence and
            type(evidence.payloads) is tuple and pin<=state.size and key_bytes(key),"invalid segmented read")
    state.encode()
    current=original_root(Stream.RAW,state.size,state.raw,evidence.bridge)
    verify_consistency(pin,state.size,original,current,evidence.consistency)
    k=route(key)
    checked=segments.query(state.size,k,low,high,latest,evidence.history,
                           lambda a,b,last,proof:marker_read(profile,state,k,a,b,last,proof))
    require(len(evidence.payloads)==len(checked),"wrong number of original segment records")
    out=[]
    for (i,h),raw in zip(checked,evidence.payloads,strict=True):
        require(type(raw) is bytes and TreeHash.leaf(raw)==h,"incorrect original segment payload")
        out.append((i,raw))
    return tuple(out)
