"""Serve authorized raw pins during proof generation using one shared incremental posting archive."""

from bisect import bisect_left
from collections import deque
from dataclasses import dataclass
from threading import RLock

from ct_cold_disclosure import TreeHash, visit
from ct_lazy_payload import Archive as PostingArchive, read_adaptive
from ct_semantic_epoch import Archive as EpochArchive, Branch, GENESIS, State, sealed
from ct_semantic_index import Anchor, KeyPath, MAPPER, SourceIndex, bit, key_bytes, verified_journal
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from vindex_history import uint, verify_raw_records, window


class MapView:
    """A single immutable epoch map supplies paths to both certified roots."""
    def __init__(self, root, column):
        self.node,self.column=root,column
        self.root=TreeHash.empty if root is None else root.roots[column]

    def terminal(self,key):
        node=self.node
        while isinstance(node,Branch):
            node=node.right if bit(key,node.split) else node.left
        return node

    def metadata(self,key):
        node=self.terminal(key)
        return (node.count,node.bound) if node is not None and node.key==key else None

    def open(self,key):
        node=self.node
        if node is None:
            return None
        steps=[]
        while isinstance(node,Branch):
            if bit(key,node.split):
                steps.append((node.split,node.left.roots[self.column]))
                node=node.right
            else:
                steps.append((node.split,node.right.roots[self.column]))
                node=node.left
        value=node.value if self.column==0 else sealed(node.count,node.bound)
        return KeyPath(node.key,value,tuple(reversed(steps)))


@dataclass
class Pending:
    before: State
    after: State
    tree: object
    tape: bytes
    accepted: bool = False


@dataclass(frozen=True)
class OriginalRange:
    first: int
    records: tuple
    siblings: tuple


@dataclass(frozen=True)
class CoveredRange:
    anchor: State
    anchor_path: tuple
    indexed: object
    clear: OriginalRange | None


class Service:
    def __init__(self,host,source_id,step_id,policy=MAPPER,*,factor=1,allowance=2):
        self.host,self.source_id,self.step_id,self.policy=host,source_id,step_id,policy
        self.store=PostingArchive(factor,allowance,auto_stride=True)
        self.writer=EpochArchive(policy,storage=self.store)
        self.queue=deque()
        self.pending={}
        self.accepted={}
        self.blocks={}
        self.lock=RLock()
        self._install(GENESIS,None)

    def _install(self,state,tree):
        normal,counted=MapView(tree,0),MapView(tree,1)
        require((state.native,state.counted)==(normal.root,counted.root) and self.store.raw.at(state.size).root==state.raw,
                'published archive does not open the certified state')
        self.store.native,self.store.counted,self.store.lookup=normal,counted,counted.metadata
        self.store.state=state

    def append_raw(self,start,records):
        """Original chronological evidence remains available before any projection proof is ready."""
        with self.lock:
            return self.store.ingest_raw(start,tuple(records))

    def prepare(self,start,records,labels,source_receipt):
        # Validation is outside the short state-change critical section.
        # Equality of native roots checks completeness of the supplied labels.
        journal=verified_journal(self.host,self.source_id,source_receipt)
        source=Anchor.journal(journal,self.policy)
        records=tuple(records)
        labels=tuple(tuple(row) for row in labels)
        require(source==SourceIndex(records,labels).anchor(),'local records or labels differ from the certified block')
        require(uint(start),'invalid expected source size')
        with self.lock:
            old=self.blocks.get(start)
            if old is not None:
                end,prior=old
                require(prior==journal,'conflicting retry at the same source size')
                return self.pending[end].tape if end in self.pending else None
            require(start==self.writer.state.size,'batch must extend the prepared source')
            tape,before,after,_=self.writer.prepare(records,labels,journal)
            entry=Pending(before,after,self.writer.map,tape)
            self.blocks[start]=(after.size,journal)
            self.queue.append(entry)
            self.pending[after.size]=entry
            return tape

    def accept(self,step_receipt):
        journal=verified_journal(self.host,self.step_id,step_receipt)
        require(len(journal)==248 and journal[:40]==b'CTSTEP02'+self.policy,'wrong step statement')
        before,after=State.decode(journal[40:144]),State.decode(journal[144:])
        with self.lock:
            if self.accepted.get(after.size)==(before,after):
                return 0
            job=self.pending.get(after.size)
            require(job is not None and job.before==before and job.after==after,'receipt is not for this pending interval')
            job.accepted=True
            count=0
            while self.queue and self.queue[0].accepted:
                first=self.queue[0]
                require(first.before==self.store.state,'broken publisher state chain')
                self._install(first.after,first.tree)
                self.queue.popleft()
                self.accepted[first.after.size]=(first.before,first.after)
                del self.pending[first.after.size]
                count+=1
            return count

    def _range(self,pin,first,stop):
        siblings=[]
        if first<stop:
            cut=self.store.raw.at(pin)
            visit(pin,[(first,stop)],lambda s,n:siblings.append(cut.subroot(s,n)),lambda _:None,lambda a,b:None)
        return OriginalRange(first,tuple(self.store.records[first:stop]),tuple(siblings))

    def evidence(self,pin,key,low,high,latest=False,*,raw_only=False):
        window(0,pin,low,high,latest)
        require(key_bytes(key),'invalid search key')
        with self.lock:
            require(pin<=self.store.raw.count,'unavailable raw cut')
            state=self.store.state
            candidate=None
            if latest and high>low and key in self.store.by_key:
                positions=self.store.by_key[key].positions
                prior=bisect_left(positions,high)
                if prior and positions[prior-1]>=low:
                    candidate=positions[prior-1]
            if raw_only or (candidate is not None and candidate>=state.size and pin>state.size):
                return self._range(pin,low if candidate is None else candidate,high)
            if pin<=state.size:
                path=consistency_path(self.store.raw.at(state.size),pin)
                return CoveredRange(state,path,self.store.query(pin,key,low,high,latest)[0],None)
            prefix_high=min(high,state.size)
            indexed=(self.store.query(state.size,key,low,prefix_high,latest)[0] if low<prefix_high else None)
            first=max(low,state.size)
            clear=self._range(pin,first,high) if first<high else None
            return CoveredRange(state,consistency_path(self.store.raw.at(pin),state.size),indexed,clear)


def replay(pin,original,key,first,stop,raw,project):
    require(type(raw) is OriginalRange and raw.first==first and type(raw.records) is tuple
            and len(raw.records)==stop-first,'incomplete unsealed range')
    verified=verify_raw_records(pin,original,range(first,stop),raw.records,raw.siblings)
    labels=project(raw.records)
    require(len(labels)==len(verified),'local projector changed the row count')
    return tuple(row for row,names in zip(verified,labels) if key in names)


def read(state,pin,original,key,low,high,latest,evidence,project):
    """project is the reader's local, preconfigured byte-to-key algorithm, never part of server evidence."""
    require(type(state) is State and uint(pin) and key_bytes(key),'untrusted query coordinates')
    window(0,pin,low,high,latest)
    if type(evidence) is OriginalRange:
        require(uint(evidence.first) and low<=evidence.first<=high and (latest or evidence.first==low),
                'invalid direct replay boundary')
        answers=replay(pin,original,key,evidence.first,high,evidence,project)
        require(evidence.first==low or answers,'no authenticated match in the shortened latest range')
    else:
        require(type(evidence) is CoveredRange and evidence.anchor==state,'missing state/range evidence')
        if pin<=state.size:
            require(evidence.clear is None,'unexpected raw tail')
            return read_adaptive(state,pin,original,key,low,high,latest,evidence.indexed,evidence.anchor_path)
        verify_consistency(state.size,pin,state.raw,original,evidence.anchor_path)
        prefix_high=min(high,state.size)
        if low<prefix_high:
            answers=read_adaptive(state,state.size,state.raw,key,low,prefix_high,latest,evidence.indexed,())
        else:
            require(evidence.indexed is None,'unnecessary prefix opening')
            answers=()
        first=max(low,state.size)
        if first<high:
            answers+=replay(pin,original,key,first,high,evidence.clear,project)
        else:
            require(evidence.clear is None,'unnecessary tail opening')
    return answers[-1:] if latest else answers
