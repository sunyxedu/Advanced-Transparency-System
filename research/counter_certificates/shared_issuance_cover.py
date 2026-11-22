"""Open selected original checkpoint views against one already verified source receipt."""

import age_hash_forest
import binary_historical_control as binary
from causal_graph_cells import Cut
from checkpoint_service import State
from ct_cold_disclosure import TreeHash, visit
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as groups
from single_posting_merkle import EMPTY
from vindex_history import digest, uint


def _grouped(source):
    if isinstance(source, groups.VerifiedGroupSource):
        return True
    require(type(source) is tuple and len(source) == 4 and type(source[1]) is binary.Endpoint,
            "expected a verified binary or grouped issuance history")
    return False


def _indices(source, requested):
    ids = tuple(requested)
    require(all(uint(i) and i <= source[1].index for i in ids)
            and all(a < b for a, b in zip(ids, ids[1:])), "invalid or repeated issuance indices")
    return ids


def _tag(grouped):
    return b"SWgroup1" if grouped else b"SWbin001"


def _terminal_leaf(source, grouped):
    p, last = source[:2]
    if grouped:
        return groups.issued_leaf(p, last.index, last.root, last.cut)
    return binary.record(p, last.index, last.state, last.vm)


def _group_view(p, index, rows, births, cut):
    root = groups.combined(p, rows, births)
    return groups.View(index, root, cut, rows, births)


class Catalogue:
    """Build once from the ordinary or grouped server's issued records, discarding per-view paths."""

    def __init__(self, source, all_views):
        self.source, self.grouped = source, _grouped(source)
        p, last = source[:2]
        require(len(all_views) == last.index + 1, "incomplete publication history")
        tree = Directory(TreeHash, True)
        self.bodies = []
        for i, fields in enumerate(all_views):
            require(type(fields) in (tuple, list) and len(fields) == (5 if self.grouped else 4)
                    and uint(fields[0]) and fields[0] == i, "unordered publication history")
            if self.grouped:
                _, rows, births, wire, _path = fields
                cut = Cut.parse(wire)
                view = _group_view(p, i, rows, births, cut)
                if i == 0:
                    initial = groups.genesis(p)
                    require((view.root, cut) == (initial.root, initial.cut), "different grouped genesis")
                if i == last.index:
                    require((view.root, cut) == (last.root, last.cut), "different grouped terminal")
                leaf = groups.issued_leaf(p, i, view.root, cut)
                body = rows + births + wire if i != last.index else rows + births
            else:
                _, wire, vm, _path = fields
                require(digest(vm), "invalid source continuation")
                state = State.decode(wire)
                if i == 0:
                    initial = binary.genesis(p)
                    require((state, vm) == (initial.state, initial.vm), "different binary genesis")
                if i == last.index:
                    require((state, vm) == (last.state, last.vm), "different binary terminal")
                leaf = binary.record(p, i, state, vm)
                body = wire + vm if i != last.index else b""
            if i:
                tree.append_leaf(leaf)
            self.bodies.append(body if i else b"")
        self.cut = tree.at(last.index)
        require(self.cut.root == last.history, "issued records differ from certified history")

    def prove(self, requested):
        ids = _indices(self.source, requested)
        output = bytearray(_tag(self.grouped))
        for index in ids:
            output.extend(self.bodies[index])
        n = self.cut.n
        spans = [(i-1, i) for i in ids if 0 < i < n]
        if spans:
            def sibling(start, size):
                # This last single leaf is already known from the verified endpoint.
                if size != 1 or start != n-1:
                    output.extend(self.cut.subroot(start, size))
            visit(n, spans, sibling, lambda _: None, lambda _a, _b: None)
        return bytes(output)


def verify_with_clocks(source, requested, packet):
    """Return the authenticated views and their original mapper continuation fields."""
    grouped = _grouped(source)
    ids = _indices(source, requested)
    p, last = source[:2]
    n = last.index
    reader = Reader(packet)
    require(reader.take(8) == _tag(grouped), "wrong shared issuance relation")
    views, leaves, clocks = {}, {}, {}
    for i in ids:
        if grouped:
            if i == 0:
                suite = age_hash_forest.Suite(p.scope)
                rows, births, cut = suite.root(0, suite.empty), EMPTY, groups.genesis(p).cut
            else:
                rows, births = reader.take(32), reader.take(32)
                cut = last.cut if i == n else Cut.parse(reader.take(153))
            view = _group_view(p, i, rows, births, cut)
            clocks[i] = cut.continuation
            if i == n:
                require(view.root == last.root, "different grouped terminal roots")
            elif i:
                leaves[i-1] = groups.issued_leaf(p, i, view.root, cut)
        else:
            if i == 0:
                view = binary.genesis(p).state
                clocks[i] = p.initial_vm
            elif i == n:
                view = last.state
                clocks[i] = last.vm
            else:
                view = State.decode(reader.take(72))
                clocks[i] = reader.take(32)
                leaves[i-1] = binary.record(p, i, view, clocks[i])
        views[i] = view
    if leaves:
        spans = [(i, i+1) for i in leaves]
        def sibling(start, size):
            return _terminal_leaf(source, grouped) if size == 1 and start == n-1 else reader.take(32)
        actual = visit(n, spans, sibling, leaves.__getitem__, TreeHash.join)
        require(actual == last.history, "different shared original-issuance root")
    reader.done()
    return views, clocks


def verify(source, requested, packet):
    """Return {issuance: State or grouped View}. Both receipt and signed raw cover precede this check."""
    return verify_with_clocks(source,requested,packet)[0]
