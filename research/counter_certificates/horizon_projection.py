"""Open exact original causal graph cells by authenticating their latest single-assignment fields."""

from dataclasses import dataclass, replace

from causal_graph_cells import Cut, Event, Resource, Rules
from causal_graph_receipt import Certificate
import causal_graph_log as graph
import external_prefix_caps as caps
import graph_issuances as issuances
import graph_block_timelines as timelines
import monotone_graph as merkle
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
from vindex_history import uint


def last_cut(p, root, index, opening):
    """Check both membership and an empty address suffix in the same native point proof."""
    address = p.at(2, index)
    cell = merkle.read(p.layout, root, [address], opening)[address]
    cut = Cut.parse(cell)
    r = merkle.Reader(opening)
    require(r.take(8) == b'MGpatch1' and r.number(4) == 1 and r.number(8) == address and r.number(1) == 0,
            'wrong cutoff frontier')
    r.value()
    count = r.number(4)
    require(36*count == len(opening)-r.at, 'invalid cutoff siblings')
    if count:
        last = int.from_bytes(opening[-36:-32], 'big')
        require(last < address.bit_count(), 'authenticated graph extends beyond the claimed cutoff')
    return cut


def legacy_opening(p, current, index, root, cut, left_half):
    """Only one mutable sibling per old issuance must be retained for the legacy check."""
    address = p.at(2, index)
    nodes = {}
    node = p.layout.width + address
    while node > 1:
        if node & 1:
            sibling = node-1
            if sibling == 2:
                nodes[sibling] = left_half
            elif sibling in current.nodes:
                nodes[sibling] = current.nodes[sibling]
        node //= 2
    cells = {address:cut.wire()}
    before, _, packet = merkle._evidence(p.layout, nodes, cells, cells)
    require(before == root and last_cut(p, root, index, packet) == cut, 'unavailable historical legacy cutoff')
    return packet


def allocated(p, index, cut, address):
    p.layout.address(address)
    lane, ordinal = divmod(address, p.stride)
    if lane == 0:
        return ordinal < cut.rows
    if lane == 1:
        return 0 < ordinal <= cut.events
    return lane == 2 and ordinal <= index


def project(p, index, cut, address, current):
    if not allocated(p, index, cut, address):
        return None
    require(type(current) is bytes, 'previously allocated cell is absent from the verified extension')
    lane, ordinal = divmod(address, p.stride)
    if lane == 0:
        item = Resource.parse(current)
        require(item.row.ordinal == ordinal and item.creator <= cut.events and item.row.born <= cut.size,
                'different original resource')
        if item.spender > cut.events:
            require(item.death > cut.size, 'inconsistent historical spend frame')
            return replace(item, spender=0, death=0).wire()
        require(item.death <= cut.size, 'future death in the old event interval')
    elif lane == 1:
        require(Event.parse(current).frame <= index, 'different original event')
    else:
        require(Cut.parse(current).size <= cut.size, 'different original issuance')
    return current


@dataclass(frozen=True)
class Source:
    verified: tuple

    @classmethod
    def verify(cls, trust, image, receipts, host, signed, sumdb=None):
        return cls(issuances.checked_source(trust, image, receipts, host, signed, sumdb, sealed=True))

    @classmethod
    def verify_blocks(cls, trust, image, receipts, host, signed, sumdb=None, *, direct=False):
        def checked(p, receipt):
            return timelines.verify_segment(p, trust, image, receipt, host, direct=direct)
        return cls(issuances.checked_cover(trust, receipts, checked, signed, sumdb))

    def at(self, index, root, cut, path, *, issued=None):
        p, cert, _, _ = issuances.at(self.verified, index, root, cut, path, issued=issued)
        return View(p, self.verified[1].root, cert)


@dataclass(frozen=True)
class View:
    rules: Rules
    current_root: bytes
    certificate: Certificate

    @classmethod
    def from_legacy(cls, source, index, root, cut, path, native_cut_opening, *, issued=None):
        p, cert, _, _ = issuances.at(source, index, root, cut, path, issued=issued)
        require(last_cut(p, root, index, native_cut_opening) == cert.terminal, 'different legacy graph cutoff')
        return cls(p, source[1].root, cert)

    def cells(self, addresses, opening):
        p, index, cut = self.rules, self.certificate.last, self.certificate.terminal
        addresses = tuple(addresses)
        require(len(set(addresses)) == len(addresses), 'repeated requested history address')
        needed = [i for i in addresses if allocated(p, index, cut, i)]
        if needed:
            latest = merkle.read(p.layout, self.current_root, needed, opening)
        else:
            require(opening is None, 'unused current graph proof')
            latest = {}
        return {i:project(p, index, cut, i, latest.get(i)) for i in addresses}

    def read(self, request, response):
        p, cert = self.rules, self.certificate
        index, size, raw, key, low, high, latest, issued = request
        cut = cert.terminal
        require(index == cert.last and uint(size) and uint(low) and uint(high) and low <= high <= size <= cut.size
                and type(latest) is bool and (issued is None or issued == graph.checkpoint(p, index, cut)),
                'different original cutoff or query')
        bridge, packet = caps.decode(response)
        verify_consistency(size, cut.size, raw, cut.raw, tuple(bridge))
        fields = caps.decode(packet)
        require(type(fields) is list and len(fields) == 6 and fields[0] == b'MGknown1' and uint(fields[1]),
                'expected a single original row')
        _, row, mode, hint, values, opening = fields
        address = p.at(0, row)
        require(row < cut.rows, 'unknown original row')
        body = self.cells([address], opening)[address]
        return graph.single_resource(p, cut, row, body, key, low, high, latest, mode, hint, values)
