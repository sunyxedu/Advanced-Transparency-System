"""Authenticate selected cumulative fanout totals and the remaining native source-group moment."""

from collections import Counter
from io import BytesIO
from struct import pack, unpack

from ct_cold_disclosure import TreeHash, visit
from margin_moment_basis import price, time_coverage
from margin_moment_wire import order, path_count
from margin_native_moment import Weights, pack_moment, read_frontier
from packed_digit_runs import require
from rank_integer_flow import SparseClosure
from rank_page_cover import Directory, split_size
from rfc_catalog_query import inclusion_path, verify_inclusion


def atom(scope, date, total):
    return TreeHash.leaf(b"MWtime01" + scope + pack(">QQ", date, total))


class PrefixTotals:
    def __init__(self, scope, degree, dates):
        require(type(scope) is bytes and len(scope) == 32 and dates == sorted(set(dates))
                and all(0 < p < len(degree) for p in dates), "invalid enrolled prefix calendar")
        self.scope, self.dates = scope, dates
        self.ids = {p: j for j, p in enumerate(dates)}
        self.sums = {}
        total = 0
        tree = Directory(TreeHash, True)
        for i, v in enumerate(degree):
            total += v
            if i + 1 in self.ids:
                self.sums[i + 1] = total
                tree.append_leaf(atom(scope, i + 1, total))
        self.cut = tree.at(len(dates))

    def prices(self):
        return {p: 12 + 32 * path_count(len(self.dates), j) for p, j in self.ids.items()}

    def packet(self, planner, channel, bought, *, joint=False):
        wire = bytearray((b"MWmulti1" if joint else b"MWtimes1") + pack(">I", len(bought)))
        spans = []
        for p in sorted(bought):
            j = self.ids[p]
            wire.extend(pack(">IQ", j, self.sums[p]))
            if joint:
                spans.append((j, j + 1))
            else:
                wire.extend(b"".join(inclusion_path(self.cut, j)))
        if spans:
            visit(len(self.dates), spans, lambda a, n: wire.extend(self.cut.subroot(a, n)), lambda _: None,
                  lambda l, r: None)
        opened = pack_moment(planner.roots, planner.base, channel)
        for r in sorted(opened, key=order):
            wire.extend(opened[r])
        return bytes(wire)


def joint_prices(intervals, beta, dates):
    """Minimum size of the joint RFC multiproof plus the exact native tail, permitting additional authentic leaves."""
    require(dates == sorted(set(dates)) and all(0 < p < len(beta) for p in dates), "invalid time calendar")
    model = SparseClosure()
    options = {p: model.node(-20) for p in dates}
    def tree(start, size):
        if size == 1:
            return options[dates[start]]
        width = split_size(size)
        node = model.node(32)
        model.arcs.extend(((tree(start, width), node), (tree(start + width, size - width), node)))
        return node
    if dates:
        root = tree(0, len(dates))
        model.arcs.append((root, model.node(32)))
    objective, bought, channel = time_coverage(intervals, beta, model, options)
    return objective, price(intervals, channel), bought, channel


def read(scope, root, dates, refs, base, beta, packet):
    stream = BytesIO(packet)
    def take(n):
        v = stream.read(n)
        require(len(v) == n, "short time-moment packet")
        return v
    tag = take(8)
    require(tag in (b"MWtimes1", b"MWmulti1"), "wrong prefix moment format")
    joint = tag == b"MWmulti1"
    count = int.from_bytes(take(4), "big")
    require(count <= len(dates), "too many prefix totals")
    previous, extra, buys, known = -1, 0, {}, {}
    for _ in range(count):
        j, total = unpack(">IQ", take(12))
        require(previous < j < len(dates), "out-of-order prefix totals")
        p = dates[j]
        require(0 < p < len(beta) and (joint or beta[p - 1] != beta[p]), "wrong prefix change point")
        if joint:
            known[j] = atom(scope, p, total)
        else:
            verify_inclusion(len(dates), j, atom(scope, p, total), root,
                             tuple(take(32) for _ in range(path_count(len(dates), j))))
        previous = j
        buys[p] = beta[p - 1] - beta[p]
        extra += buys[p] * total
    if known:
        hashed = visit(len(dates), [(j, j + 1) for j in known], lambda a, n: take(32), known.__getitem__,
                       TreeHash.join)
        require(root == hashed, "wrong cumulative prefix multiproof")
    offset = sum(buys.values())
    shifted = []
    for i, level in enumerate(beta):
        offset -= buys.get(i, 0)
        shifted.append(level - offset)
    w, mult = Weights(base, shifted), Counter(refs.values())
    for r in sorted(mult, key=order):
        term = w.score(r)
        if term is None:
            values = [w.score(child) for child in read_frontier(r, stream)]
            require(all(c is not None for c in values), "missing time-adjusted native score")
            term = sum(values)
        extra += term * mult[r]
    require(not stream.read(1), "surplus chronological moment evidence")
    return extra
