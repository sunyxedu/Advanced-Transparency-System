"""Read complete raw history across a certified prefix and a separately certified contiguous suffix."""

from dataclasses import dataclass

import checkpoint_service as service
from ct_semantic_index import key_bytes, verified_journal
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from vindex_history import window


@dataclass(frozen=True,slots=True)
class Interval:
    start: int
    raw_at_start: bytes
    end: service.State


def verified_interval(host,image,receipt,policy,mode):
    body = verified_journal(host,image,receipt)
    require(len(body) == 153 and body[:41] == b"CPSPAN01"+policy+bytes([mode]),"wrong certified suffix")
    start = int.from_bytes(body[41:49],"big")
    end = service.State.decode(body[81:])
    require(start < end.size,"empty or reversed certified suffix")
    return Interval(start,body[49:81],end)


@dataclass(frozen=True,slots=True)
class Cover:
    prefix_mode: int
    suffix_mode: int
    prefix: service.State
    suffix: service.State


def connect(prefix_mode,prefix,suffix_mode,span):
    service.genesis(prefix_mode)
    service.genesis(suffix_mode)
    require(type(prefix) is service.State and type(span) is Interval and
            prefix.size == span.start and prefix.raw == span.raw_at_start and prefix.size < span.end.size,
            "semantic prefix and suffix do not share an original checkpoint")
    return Cover(prefix_mode,suffix_mode,prefix,span.end)


@dataclass(frozen=True,slots=True)
class Evidence:
    bridge: tuple
    early: service.Evidence | None
    late: service.Evidence | None


def evidence(left,right,pin,key,low,high,latest):
    window(0,pin,low,high,latest)
    a,b = left.state.size,right.state.size
    require(right.start == a and pin <= b,"wrong interval archive")
    anchor = a if pin <= a else b
    tree = left.tree if pin <= a else right.tree
    bridge = consistency_path(tree.at(anchor),pin)
    before_end,after_start = min(high,a),max(low,a)
    late = early = None
    if after_start < high:
        late = right.evidence(b,key,after_start,high,latest)
    if low < before_end and not (latest and late is not None and late.payloads):
        early = left.evidence(a,key,low,before_end,latest)
    return Evidence(bridge,early,late)


def read(pp,sp,cover,pin,original,key,low,high,latest,proof):
    window(0,pin,low,high,latest)
    require(type(cover) is Cover and key_bytes(key) and type(proof) is Evidence and pin <= cover.suffix.size,
            "query outside the certified interval cover")
    early,late = cover.prefix,cover.suffix
    anchor = early if pin <= early.size else late
    verify_consistency(pin,anchor.size,original,anchor.raw,proof.bridge)
    after_start, before_end = max(low,early.size),min(high,early.size)
    newer = older = ()
    if after_start < high:
        newer = service.read(sp,cover.suffix_mode,late,late.size,late.raw,key,after_start,high,latest,proof.late)
    else:
        require(proof.late is None,"irrelevant suffix opening")
    if low < before_end and not (latest and newer):
        older = service.read(pp,cover.prefix_mode,early,early.size,early.raw,key,low,before_end,latest,proof.early)
    else:
        require(proof.early is None,"irrelevant prefix opening")
    result = older+newer
    return result[-1:] if latest else result


class Schedule:
    """Charge preemptible units; caller supplies the work performed by its configured indexing backend."""
    def __init__(self):
        self.debt = self.work = self.spent = self.busy_budget = 0
        self.size = self.base = self.longest_suffix = self.epochs = 0

    def tick(self,work,budget,size=1):
        require(type(work) is int and work >= 0 and type(budget) is int and budget > 0
                and type(size) is int and size > 0,"bad scheduler unit")
        previous = self.debt
        self.work += work
        self.debt += work
        used = min(self.debt,budget)
        self.debt -= used
        self.spent += used
        self.size += size
        if self.debt:
            if not previous:
                self.base = self.size-size
                self.epochs += 1
            self.busy_budget += budget
            self.longest_suffix = max(self.longest_suffix,self.size-self.base)
        else:
            self.base = self.size
        require(self.busy_budget <= self.spent <= self.work and self.debt == self.work-self.spent,
                "inconsistent busy-work charge")
        return self.debt > 0
