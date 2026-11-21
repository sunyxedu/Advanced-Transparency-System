"""Recover every native graph root in an original source block from a single sparse endpoint patch."""

from dataclasses import dataclass, replace
from struct import pack

from causal_graph_cells import Cut, Event, Resource
from causal_graph_receipt import profile_wire
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import graph_issuances as issuances
import monotone_graph as merkle
from packed_digit_runs import require
from vindex_history import uint


@dataclass(slots=True)
class Timeline:
    entering: bytes
    changes: list

    @property
    def terminal(self):
        return self.changes[-1][1] if self.changes else self.entering


def leaf_history(p, before, after, lo, hi):
    old = p.layout.leaf(before)
    if before == after:
        return Timeline(old, [])
    require(type(after) is bytes, 'original graph data cannot disappear')
    final = p.layout.leaf(after)
    if after[:1] == b'R':
        item = Resource.parse(after)
        unspent = replace(item, spender=0, death=0).wire()
        if before is not None:
            require(before == unspent and item.row.born <= lo < item.death <= hi, 'previously spent resource')
            return Timeline(old, [(item.death, final)])
        born = item.row.born
        require(lo < born <= hi and (not item.spender or born <= item.death <= hi), 'invalid resource clock')
        if item.spender and born < item.death:
            return Timeline(old, [(born, p.layout.leaf(unspent)), (item.death, final)])
        return Timeline(old, [(born, final)])
    time = Cut.parse(after).size if after[:1] == b'C' else Event.parse(after).end
    require(before is None and lo < time <= hi, 'invalid immutable graph clock')
    return Timeline(old, [(time, final)])


def merge(join, left, right):
    a, b = left.entering, right.entering
    initial = join(a, b)
    x, y = left.changes, right.changes
    i = j = 0
    result = []
    while i < len(x) or j < len(y):
        time = x[i][0] if j == len(y) or i < len(x) and x[i][0] < y[j][0] else y[j][0]
        if i < len(x) and x[i][0] == time:
            a = x[i][1]
            i += 1
        if j < len(y) and y[j][0] == time:
            b = y[j][1]
            j += 1
        result.append((time, join(a, b)))
    return Timeline(initial, result)


def history_root(peaks):
    root = None
    for peak in reversed(peaks):
        root = peak if root is None else TreeHash.join(peak, root)
    return TreeHash.empty if root is None else root


def derive(p, initial, stop, root, peaks, patch):
    require(uint(stop) and initial.index < stop < p.stride and len(peaks) == initial.index.bit_count()
            and history_root(peaks) == initial.history, 'different initial source history')
    if initial.index == 0:
        require(initial == issuances.start(p), 'different initial original graph')
    old, new, changes, opaque = merkle.fields(p.layout, patch)
    merkle.check_changes(p, old, new, changes)
    require(stop-initial.index <= len(changes) and old.get(p.at(2, initial.index)) == initial.cut.wire(),
            'missing entering original cutoff')
    planned = range(initial.index+1, stop+1)
    wanted = [p.at(2, i) for i in planned]
    actual = [i for i in new if i in changes and i >= p.at(2, 0)]
    require(actual == wanted and all(old[i] is None for i in wanted), 'incomplete or future original issuance')
    cuts = [Cut.parse(new[i]) for i in wanted]
    last = cuts[-1]
    stats = dict(changed_addresses=len(changes), opened_addresses=len(new), opaque_hashes=len(opaque),
                 frontier_subtrees=0, entering_joins=0, temporal_joins=0, leaf_clocks=0)

    def leaf(_, i):
        times = leaf_history(p, old[i], new[i], initial.cut.size, last.size)
        stats['leaf_clocks'] += len(times.changes)
        return times

    def missing(_, height):
        i = stats['frontier_subtrees']
        stats['frontier_subtrees'] += 1
        digest = opaque.get(i)
        require(digest is None or digest != p.layout.empty[height], 'explicit default graph sibling')
        return Timeline(p.layout.empty[height] if digest is None else digest, [])

    def branch(_, l, r):
        times = merge(p.layout.join, l, r)
        stats['entering_joins'] += 1
        stats['temporal_joins'] += len(times.changes)
        return times

    times = merkle.walk_frontier(p.layout, list(new), leaf, missing, branch)
    require((not opaque or next(reversed(opaque)) < stats['frontier_subtrees']) and times.entering == initial.root
            and times.terminal == root and len(times.changes) == len(cuts), 'different native graph endpoints or clocks')
    frontier = list(peaks)
    for i, cut, (clock, native) in zip(planned, cuts, times.changes, strict=True):
        require(cut.size == clock, 'native projection differs from the source publication sequence')
        node = issuances.record(p, i, native, cut)
        n = i-1
        while n & 1:
            node = TreeHash.join(frontier.pop(), node)
            n >>= 1
        frontier.append(node)
    return issuances.State(stop, root, last, history_root(frontier)), times, stats


def job(p, trust, initial, stop, root, peaks, patch, *, raw_source=None):
    final, times, stats = derive(p, initial, stop, root, peaks, patch)
    _, source, mode = trust.parts
    source_id = bytes.fromhex(source) if raw_source is None else trust.raw_image
    tag = b'GBinput1' if raw_source is None else b'GBinput2'
    wire = (tag+bytes([mode])+profile_wire(p, trust.origin.encode(), trust.raw_image)+source_id+
            pack('>Q', initial.index)+initial.root+initial.cut.wire()+b''.join(peaks)+pack('>Q', stop)+root+
            merkle.field(patch))
    if raw_source is not None:
        wire += merkle.field(raw_source)
    tag = b'GBclaim1' if raw_source is None else b'GBclaim2'
    claim = tag+bytes([mode, p.bits])+p.scope+source_id+initial.wire()+final.wire()
    return wire, claim, times, stats


def verify_segment(p, trust, image, receipt, host, *, direct=False):
    _, source, mode = trust.parts
    r = merkle.Reader(verified_journal(host, image, receipt))
    tag = b'GBclaim2' if direct else b'GBclaim1'
    source_id = trust.raw_image if direct else bytes.fromhex(source)
    require(r.take(8) == tag and r.number(1) == mode and r.number(1) == p.bits and r.take(32) == p.scope
            and r.take(32) == source_id, 'unapproved raw source or graph timeline')
    a, b = issuances.State.parse(r), issuances.State.parse(r)
    r.done()
    require(a.index < b.index < p.stride, 'empty original block')
    return a, b
