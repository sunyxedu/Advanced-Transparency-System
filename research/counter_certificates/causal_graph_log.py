"""Produce and check complete original key windows in the graph validated by an endpoint certificate."""

from bisect import bisect_left, bisect_right
from dataclasses import replace

import birth_predecessors as keys
from causal_graph_cells import Cut, Event, H, Resource, emit, finish, frame_seed
from causal_graph_source import Stamp, consume, inputs
from causal_inventory_lookup import checked_values
from counted_occurrence_log import anchors
from ct_balance_log import route
import external_prefix_caps as caps
import monotone_graph as merkle
import one_boundary_window as one
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
from single_row_history import replacements
from vindex_history import uint


def genesis(p):
    graph = merkle.Archive(p)
    graph.update({p.at(0, 0): Resource(p.sentinel, 0).wire(), p.at(2, 0): p.genesis.wire()})
    return graph


def checkpoint(p, index, cut):
    return H(b'MGissue1', p.scope, index.to_bytes(8, 'big'), cut.wire())


class Archive:
    def __init__(self, profile, tree, records):
        self.p, self.tree, self.records = profile, tree, records
        self.graph = genesis(profile)
        self.roots, self.cuts, self.sources, self.patches = [self.graph.root], [profile.genesis], [], []
        self.stamps, self.deltas = [Stamp.from_cut(0, profile.genesis)], []
        self.keys, self.versions = None, {None: [(0,0)]}
        self.positions, self.rank_rows = {}, {}

    def append(self, frame, labels):
        p, previous = self.p, self.cuts[-1]
        end = previous.size+len(labels)
        require(labels and end <= len(self.records), 'incomplete graph source input')
        source = inputs(p, self.stamps[-1], frame, self.tree, self.records[previous.size:end], labels)
        stamp, occurrences = consume(p, self.stamps[-1], frame, source)
        require(stamp.raw == self.tree.at(end).root, 'graph source differs from the original log')
        number = len(self.cuts)
        cut = Cut(end, stamp.events, 0, stamp.raw, stamp.continuation, stamp.journal, stamp.tape)
        key_tree, changed, live, added = self.keys, {}, {}, []
        ordinal, tape = previous.rows, frame_seed(p.scope, number, previous, cut)
        for eid, (key, pos, leaf) in enumerate(occurrences, previous.events+1):
            prior = keys.at(key_tree, key, end)
            index = live[prior] if prior in live else self.versions[prior][-1][1]
            address = p.at(0, index)
            old = Resource.parse(changed[address] if address in changed else self.graph.cells[address])
            require(not old.spender, 'honest writer selected an already spent row')
            new = replacements(p, old.row, key, pos, leaf, ordinal, end)
            tape = emit(tape, key, pos, leaf)
            event = Event(number, end, index, ordinal, len(new), key, pos, leaf, tape)
            changed[p.at(1,eid)] = event.wire()
            changed[address] = replace(old, spender=eid, death=end).wire()
            if old.row.key != key:
                key_tree = keys.insert(key_tree, key, end)
            for row in new:
                changed[p.at(0,row.ordinal)] = Resource(row, eid).wire()
                live[row.key] = row.ordinal
            added.append((key, pos, new[-1].ordinal))
            ordinal += len(new)
        require(finish(tape) == stamp.tape, 'different numbered source tape')
        cut = replace(cut, rows=ordinal)
        changed[p.at(2,number)] = cut.wire()
        before, patch = self.graph.update(changed)
        self.keys = key_tree
        for key, index in live.items():
            self.versions.setdefault(key, []).append((end, index))
        for key, pos, index in added:
            self.positions.setdefault(key, []).append(pos)
            self.rank_rows.setdefault(key, []).append(index)
        self.cuts.append(cut)
        self.stamps.append(stamp)
        self.roots.append(self.graph.root)
        self.patches.append(patch)
        self.deltas.append(before)
        self.sources.append(source)
        return cut

    def since(self, cut):
        require(type(cut) is int and 0 <= cut < len(self.cuts), 'unknown original graph cut')
        original = {}
        for delta in self.deltas[cut:]:
            for i, value in delta.items():
                original.setdefault(i, value)
        return self.graph.certify_since(self.roots[cut], original)

    def query(self, view, key_bytes, low, high, latest, *, single=False, include_cut=True):
        p = self.p
        require(type(view) is int and 0 <= view < len(self.cuts) and uint(low) and uint(high) and
                low <= high <= self.cuts[view].size and type(latest) is bool, 'invalid graph query')
        size = self.cuts[view].size
        key = route(key_bytes)
        prior = keys.at(self.keys, key, size)
        versions = self.versions[prior]
        version = bisect_right(versions, (size,1 << 64))-1
        row_id = versions[version][1]
        row = Resource.parse(self.graph.cells[p.at(0,row_id)]).row
        left = right = None
        ids, values = [], []
        if row.key == key:
            positions = self.positions[key]
            left = None if latest else bisect_left(positions, low, 0, row.count)
            right = bisect_left(positions, high, 0, row.count)
        if single:
            def get_row(i):
                return Resource.parse(self.graph.cells[p.at(0,i)]).row
            idx, mode, hint, values = one.make(key,low,high,latest,row,left,right,self.rank_rows.get(key,()),
                                               self.positions.get(key,()),self.records,get_row)
            addresses = [p.at(0,idx)] + ([p.at(2,view)] if include_cut else [])
            return caps.encode([b'MGone001' if include_cut else b'MGknown1',idx,mode,hint,values,self.graph.opening(addresses)])
        if row.key == key:
            ids = [self.rank_rows[key][r-1] for r in anchors(left,right,row.count) if r != row.count]
            ranks = ([right] if right and positions[right-1] >= low else []) if latest else range(left+1,right+1)
            values = [[positions[r-1], self.records[positions[r-1]]] for r in ranks]
        addresses = [p.at(0,row_id), *(p.at(0,i) for i in ids)] + ([p.at(2,view)] if include_cut else [])
        fields = [row_id, left, right, ids, values, self.graph.opening(addresses)]
        return caps.encode(fields if include_cut else [b'MGmultiK', *fields])


def read(p, root, source, size, raw, bridge, label, low, high, latest, packet, *, issued=None):
    """Root must have a valid graph certificate and source must have independent original-policy provenance."""
    require(isinstance(source, Stamp), 'expected an authentic original source statement')
    return read_at(p, root, source.index, size, raw, bridge, label, low, high, latest, packet, issued=issued, source=source)


def single_resource(p, cut, index, body, label, low, high, latest, mode, hint, values):
    item = Resource.parse(body)
    row = item.row
    require(uint(index) and row.ordinal == index < cut.rows and row.born <= cut.size,
            'row beyond original graph cutoff')
    return one.check(p,row,item.death if item.spender else None,cut.size,route(label),low,high,latest,mode,hint,values)


def read_at(p, root, view, size, raw, bridge, label, low, high, latest, packet, *, issued=None, source=None, known_cut=None):
    """The caller establishes graph validity and authentic source coverage through view."""
    require(uint(view) and uint(size) and uint(low) and uint(high) and low <= high <= size and type(latest) is bool,
            'incorrect graph raw extent')
    v = caps.decode(packet)
    known_multi = type(v) is list and len(v) == 7 and v[0] == b'MGmultiK'
    if known_multi:
        v = v[1:]
        require(uint(v[0]), 'incorrect preauthenticated multi-anchor format')
    require(type(v) is list and len(v) == 6 and type(v[4]) is list, 'incorrect graph query format')
    single = v[0] in (b'MGone001', b'MGknown1')
    omitted = v[0] == b'MGknown1' or known_multi
    if single:
        _, index, mode, hint, values, proof = v
        ids = ()
    else:
        index, left, right, ids, values, proof = v
        require(type(ids) is list and len(ids) <= 3 and all(map(uint,ids)), 'invalid historic rank identifiers')
    require(uint(index) and (not omitted or isinstance(known_cut,Cut)), 'missing authenticated issuance metadata')
    ca = p.at(2, view)
    addresses = [p.at(0,index), *(p.at(0,j) for j in ids)] + ([] if omitted else [ca])
    opened = merkle.read(p.layout, root, addresses, proof)
    cut = known_cut if omitted else Cut.parse(opened[ca])
    require((source is None or Stamp.from_cut(view, cut) == source) and (issued is None or issued == checkpoint(p,view,cut)),
            'graph cut differs from the authenticated original source or issuance')
    require(size <= cut.size, 'query beyond original graph seal')
    verify_consistency(size, cut.size, raw, cut.raw, bridge)
    if single:
        return single_resource(p,cut,index,opened[p.at(0,index)],label,low,high,latest,mode,hint,values)
    item = Resource.parse(opened[p.at(0,index)])
    row = item.row
    require(row.ordinal == index < cut.rows and row.born <= cut.size, 'row beyond original graph cutoff')
    key = route(label)
    require(not item.spender or item.death > cut.size, 'row no longer live at the original cut')
    if row.key != key:
        require((row.key is None or row.key < key) and (row.successor is None or key < row.successor)
                and left is None and right is None and not ids and not values, 'incorrect original graph gap')
        return ()
    c = row.count
    require(uint(right) and right <= c and (left is None if latest else uint(left) and left <= right),
            'incorrect original graph ranks')
    ranks = [r for r in anchors(left,right,c) if r != c]
    require(len(ranks) == len(ids), 'wrong original graph rank count')
    events = {c: row.event()}
    for r, j in zip(ranks,ids,strict=True):
        boundary = Resource.parse(opened[p.at(0,j)]).row
        require(boundary.ordinal == j < cut.rows and boundary.key == key and boundary.count == r and
                boundary.last < cut.size, 'different historic graph rank')
        events[r] = boundary.event()
    return checked_values(p,key,c,low,high,latest,left,right,events,values)
