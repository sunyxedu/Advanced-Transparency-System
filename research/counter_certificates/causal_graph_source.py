"""Bind a genuine CPSRC001/002 output to the precise event tape used in graph queries."""

from dataclasses import dataclass, replace
from hashlib import sha256

from causal_graph_cells import Cut, emit, finish, frame_seed
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_postings as posting
from packed_digit_runs import require
import rfc_source_batch as raw_batch
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Stamp:
    index: int
    size: int
    raw: bytes
    continuation: bytes
    journal: bytes
    events: int
    tape: bytes

    @classmethod
    def from_cut(cls, index, cut):
        return cls(index, cut.size, cut.raw, cut.continuation, cut.journal, cut.events, cut.tape)


def inputs(p, old, frame, tree, records, labels):
    require(frame.journal[:8] in (b'CPSRC001', b'CPSRC002'), 'unknown original source journal')
    src, _ = manifest.make(p.policy, old.size, records, labels, tree_catalogue=frame.journal[:8] == b'CPSRC002')
    require(src.statement() == frame.journal, 'honest mapping disagrees with verified source frame')
    items = {}
    for index, (row, names) in enumerate(zip(records, labels, strict=True), old.size):
        for name in set(names):
            items.setdefault(route(name), []).append([index, TreeHash.leaf(row)])
    return caps.encode([list(manifest.starting_peaks(tree, old.size)), list(src.roots),
                        [[key.to_bytes(32,'big'), items[key]] for key, _ in src.rows]])


def consume(p, previous, frame, packet):
    """Caller authenticates the image, true start/continuation and journal. No row hints enter this step."""
    require(isinstance(previous, Stamp) and frame.before == previous.continuation and digest(frame.after),
            'wrong original policy continuation')
    journal = frame.journal
    require(type(journal) is bytes and len(journal) == 124 and journal[:8] in (b'CPSRC001',b'CPSRC002')
            and journal[8:40] == p.policy and int.from_bytes(journal[40:48],'big') == previous.size,
            'wrong original policy, offset or journal encoding')
    count = int.from_bytes(journal[48:56],'big')
    require(0 < count <= 1 << 20 and uint(previous.size+count), 'invalid original frame extent')
    v = caps.decode(packet)
    require(type(v) is list and len(v) == 3 and all(type(x) is list for x in v), 'invalid graph source evidence')
    peaks, roots, groups = v
    shape = raw_batch.phase(previous.size, count)
    raw = raw_batch.append(previous.size, previous.raw, tuple(peaks), count, shape, tuple(roots))
    end = previous.size + count
    rows, events, seen = [], [], set()
    for entry in groups:
        require(type(entry) is list and len(entry) == 2 and digest(entry[0]) and type(entry[1]) is list and entry[1],
                'invalid canonical source group')
        key = int.from_bytes(entry[0], 'big')
        require(key not in seen, 'duplicate canonical source key')
        seen.add(key)
        stack = []
        for i, item in enumerate(entry[1]):
            require(type(item) is list and len(item) == 2 and uint(item[0]) and previous.size <= item[0] < end
                    and digest(item[1]), 'incorrect raw event in graph source')
            pos, leaf = item
            posting.carry(i, stack, posting.atom(pos, leaf), posting.join)
            events.append((key,pos,leaf))
        rows.append((key, posting.fold(stack, posting.join)))
    src = manifest.Manifest(p.policy, previous.size, count, tuple(roots), tuple(rows), journal[:8] == b'CPSRC002')
    require(src.statement() == journal, 'unmatched source group, original leaf or raw forest')
    current = Cut(end, previous.events + len(events), 0, raw, frame.after, sha256(journal).digest(), b'')
    number = previous.index + 1
    tape = frame_seed(p.scope, number, previous, current)
    for event in events:
        tape = emit(tape, *event)
    return Stamp.from_cut(number, replace(current, tape=finish(tape))), events
