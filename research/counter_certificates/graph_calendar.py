"""Use a certified calendar table at the exact hash root proved by an original log's graph receipt."""

from struct import pack, unpack

from calendar_hash_archive import Head, Tables, check_point, extend
import calendar_hash_micro as micro
import causal_graph_log as graph
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import hash_epoch_tables as tab
from historical_point_vector import Pin
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
from vindex_history import uint


class Kernel:
    def __init__(self, rules):
        self.context, self.radix, self.join = rules.scope, rules.layout.width, rules.layout.join

    @staticmethod
    def label(level, digit, pin):
        tab.valid_child(level, pin)
        return pin.root


def domain(scope, start):
    return tab.h(b'HCpage01', scope, pack('>BQQ', 1, 0, start))


def claim(p, head):
    return (b'GCclaim1'+p.scope+pack('>IQQ', p.layout.width, head.first, head.last)+head.before+head.after
            +pack('>II', head.count, head.edits)+head.roots+head.lives)


class Window:
    """Direct whole-window prover. Each build and retained witness is charged at its actual size."""
    def __init__(self, p, archive, clock=0):
        self.p, self.kernel, self.clock = p, Kernel(p), clock
        self.initial = [Pin(0, p.layout.leaf(archive.cells.get(i))) for i in range(self.kernel.radix)]
        self.capture = micro.Capture(self.kernel, 1, self.initial, clock)
        require(self.capture.tree.nodes[1] == archive.root, 'different original graph at window entry')
        self.published = []
        self.edits = 0

    def add(self, archive, changed):
        writes = [(i, Pin(0, self.p.layout.leaf(archive.cells.get(i)))) for i in changed]
        require(writes and self.edits+len(writes) <= 2*self.kernel.radix, 'start a new graph window')
        portion = self.capture.publish(writes)
        require(portion[0].after == archive.root, 'different original graph after publication')
        self.published.append(portion)
        self.edits += len(writes)
        return Pin(portion[0].last, archive.root)

    def prepare(self):
        p, start = self.p, self.clock
        dom = domain(p.scope, start)
        segment = micro.make(dom, self.kernel.radix, self.published)
        initial = self.published[0][0].before
        base = Tables(dom, start, start, initial, initial, [],
                      [tab.life(i, start, 0, v) for i, v in enumerate(self.initial)], self.kernel.radix)
        tables = extend(self.kernel, 1, base, segment)
        wire = [b'GCinput1', p.scope, pack('>IQ', self.kernel.radix, start), *(v.root for v in self.initial),
                pack('>I', len(self.published))]
        for col, edits, _ in self.published:
            wire.append(pack('>QI', col.last, col.count))
            for i, _, new in edits:
                wire.extend((pack('>I', i), new.root))
        return tables, b''.join(wire), claim(p, tables.head)


def verify(p, receipt, host, image):
    r = Reader(verified_journal(host, image, receipt))
    require(r.take(8) == b'GCclaim1' and r.take(32) == p.scope and r.number(4) == p.layout.width,
            'wrong native graph history program or source')
    result = Head(r.number(8), r.number(8), r.take(32), r.take(32), r.number(4), r.number(4), r.take(32), r.take(32))
    r.done()
    require(result.first < result.last and 0 < result.count <= result.edits <= 2*p.layout.width,
            'invalid original graph calendar size')
    return result


def response(p, pin, tables, packet, bridge):
    tag, i, mode, hint, values, original = caps.decode(packet)
    require(tag == b'MGknown1', 'expected a single original row at an authenticated issuance')
    address = p.at(0, i)
    body = graph.merkle.read(p.layout, pin.root, [address], original)[address]
    child, proof = tables.opening(pin, address)
    require(child == Pin(0, p.layout.leaf(body)), 'issued archive changed a source graph cell')
    position, col, path, ix, row, life_path = proof
    return caps.encode([bridge, i, mode, hint, values, body, pin.version,
                        [position, col.wire(), path, ix, row, life_path]])


def read(source, head, request, packet):
    p, cert, _, _ = source
    view, size, raw, name, low, high, latest, issued = request
    require(view == cert.last and uint(size) and uint(low) and uint(high) and low <= high <= size <= cert.terminal.size
            and type(latest) is bool and (issued is None or issued == graph.checkpoint(p, view, cert.terminal)),
            'different original issuance or raw interval')
    bridge, i, mode, hint, values, body, version, lookup = caps.decode(packet)
    verify_consistency(size, cert.terminal.size, raw, cert.terminal.raw, tuple(bridge))
    pos, wire, col_path, ix, row, life_path = lookup
    require(type(wire) is bytes and len(wire) == 84 and uint(i) and uint(version), 'bad original column or address')
    first, last, count = unpack('>QQI', wire[:20])
    col = micro.Column(first, last, wire[20:52], wire[52:84], count)
    addr = p.at(0, i)
    child = check_point(domain(p.scope, head.first), p.layout.width, 1, head, Pin(version, cert.root), addr,
                        (pos, col, col_path, ix, row, life_path))
    require(type(body) is bytes and child == Pin(0, p.layout.leaf(body)), 'different authenticated graph row')
    return graph.single_resource(p, cert.terminal, i, body, name, low, high, latest, mode, hint, values)
