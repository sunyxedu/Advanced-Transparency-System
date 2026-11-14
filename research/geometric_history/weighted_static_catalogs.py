"""Completed raw-block certificates with mass-band catalog retention.

Saved certificates are explicit external objects. In diagnostics they are
full Evidence packets, whose storage and linear verification are additional.
The source cache alone can reconstruct any final interval without old trees.
"""

from collections import Counter
from bisect import bisect_left
from dataclasses import dataclass

from .certified_history import chronicle_bridge
from .counted_history import build_tree, empty_root, leaf_hash, require, verify_prefix
from .shared_witness_archive import CompleteChronicle
from .static_raw_catalog import (DOMAIN, Evidence, State, Statement, Window, advice, check_step,
                                 entries, genesis, make_window, open_span, read_span, verify_window)
from .streamed_openings import AppendFrontier


def proposed(old, records, frontier):
    if not records:
        return old
    tree = AppendFrontier(old.context, 'raw', old.raw_count, old.raw_root, frontier)
    count = 0
    for i, raw in enumerate(records, old.raw_count):
        require(type(raw) is bytes, 'incoming raw record')
        tree.append(raw.hex())
        count += len(entries(old.context, i, (raw,)))
    n, root, _ = tree.finish()
    return State(old.context, n, root, old.raw_bytes + sum(map(len, records)), old.incidences + count)


@dataclass(frozen=True)
class Plan:
    new: State
    first: int
    last: int
    previous: int | None


@dataclass(frozen=True)
class Certified:
    statement: Statement
    proof: object


@dataclass(frozen=True)
class Node:
    certified: Certified
    first: int
    previous: int | None


@dataclass(frozen=True)
class Catalog:
    values: tuple
    tree: object


@dataclass(frozen=True)
class Pending:
    plan: Plan
    records: tuple
    statement: Statement
    catalog: Catalog
    evidence: Evidence


class Archive:
    def __init__(self, context='weighted-static/comma-prefix-mapper-v1'):
        self.states, self.heads, self.nodes = [genesis(context)], [None], []
        self.raw = CompleteChronicle(context, 'raw')
        self.catalogs, self.pins, self.bands = {}, Counter(), {0: 0}
        self.deleted_catalogs = 0

    def ids(self, publication):
        require(type(publication) is int and 0 <= publication < len(self.heads), 'publication range')
        result, current = [], self.heads[publication]
        while current is not None:
            result.append(current)
            current = self.nodes[current].previous
        return tuple(reversed(result))

    def cover(self, publication):
        return tuple(self.nodes[i].certified for i in self.ids(publication))

    def plan(self, new):
        check_step(self.states[-1], new)
        first, current = len(self.states) - 1, self.heads[-1]
        mass = new.mass - self.states[-1].mass
        if mass:
            while current is not None:
                child = self.nodes[current]
                statement = child.certified.statement
                weight = statement.new.mass - statement.old.mass
                if weight.bit_length() > mass.bit_length():
                    break
                first, mass, current = child.first, mass + weight, child.previous
        return Plan(new, first, len(self.states), current)

    def prepare(self, records):
        require(type(records) is tuple, 'incoming tuple')
        old = self.states[-1]
        new = proposed(old, records, self.raw.frontier(old.raw_count))
        plan = self.plan(new)
        first = self.states[plan.first]
        combined = tuple(bytes.fromhex(self.raw.values[i])
                         for i in range(first.raw_count, old.raw_count)) + records
        values = entries(old.context, first.raw_count, combined)
        ordered = tuple(sorted(values, key=lambda row: row[:2]))
        catalog = Catalog(ordered, build_tree(old.context, DOMAIN, ordered))
        evidence = Evidence(combined, self.raw.frontier(first.raw_count) if records else (),
                            tuple(advice(values)) if records else ())
        return Pending(plan, records, Statement(first, new, catalog.tree.root), catalog, evidence)

    def commit(self, pending, certificate, check):
        require(type(pending) is Pending and pending.plan == self.plan(pending.plan.new),
                'stale publication plan')
        plan, statement = pending.plan, pending.statement
        require(statement.old == self.states[plan.first] and statement.new == plan.new
                and proposed(self.states[-1], pending.records,
                             self.raw.frontier(self.states[-1].raw_count)) == plan.new,
                'publication source mismatch')
        require(pending.catalog.tree.root == statement.root
                and pending.catalog.tree.count == len(pending.catalog.values) == statement.count,
                'publication catalog mismatch')
        nonempty = plan.new.raw_count > self.states[-1].raw_count
        if nonempty:
            require(certificate is not None and check(statement, certificate) is True,
                    'final correspondence rejected')
        else:
            require(certificate is None and statement.root == empty_root(statement.old.context, DOMAIN),
                    'empty publication certificate')
        # No accepted state, source leaf or retained catalog is mutated before
        # the actual final certificate is checked. Crash durability is separate.
        for raw in pending.records:
            self.raw.append(raw.hex())
        if nonempty:
            index = len(self.nodes)
            self.nodes.append(Node(Certified(statement, certificate), plan.first, plan.previous))
            self.catalogs[index] = pending.catalog
            head = index
        else:
            head = self.heads[-1]
        self.states.append(plan.new)
        self.heads.append(head)
        publication = len(self.states) - 1
        band = plan.new.mass.bit_length() - 1
        old_anchor = self.bands.get(band)
        # Install new references before dropping the old band's references.
        for index in self.ids(publication):
            require(index in self.catalogs, 'missing new cover catalog')
            self.pins[index] += 1
        self.bands[band] = publication
        if old_anchor is not None:
            for index in self.ids(old_anchor):
                self.pins[index] -= 1
                if not self.pins[index]:
                    del self.pins[index], self.catalogs[index]
                    self.deleted_catalogs += 1

    def query(self, publication, key, start, stop, latest=False):
        require(type(publication) is int and 0 <= publication < len(self.states), 'query publication')
        old = self.states[publication]
        require(0 <= start <= stop <= old.raw_count, 'original raw range')
        at = self.bands[old.mass.bit_length() - 1]
        anchor = self.states[at]
        windows, winner = [], None
        for index in self.ids(at):
            statement = self.nodes[index].certified.statement
            needed = start < stop and start < statement.new.raw_count and stop > statement.old.raw_count
            if needed:
                catalog = self.catalogs[index]
                if latest:
                    high = bisect_left(catalog.values, (key, stop), key=lambda row: row[:2])
                    low = max(0, high - 1)
                    windows.append(Window(low, high, open_span(catalog.tree, low,
                                          min(len(catalog.values), high + 1)), ()))
                    if high:
                        candidate = catalog.values[high - 1]
                        if candidate[0] == key and start <= candidate[1] < stop:
                            if winner is None or winner[1] < candidate[1]:
                                winner = candidate
                else:
                    windows.append(make_window(catalog.tree, catalog.values, key, start, stop, self.raw))
            else:
                windows.append(None)
        return Query(old, anchor, self.cover(publication), None if old == anchor else self.cover(at),
                     chronicle_bridge(self.raw, old.raw_count, anchor.raw_count), tuple(windows),
                     None if winner is None else bytes.fromhex(self.raw.values[winner[1]]))


def verify_cover(target, cover, check):
    require(type(target) is State and type(cover) is tuple
            and len(cover) <= target.mass.bit_length(), 'static cover framing')
    current, rank = genesis(target.context), target.mass.bit_length()
    for item in cover:
        require(type(item) is Certified and type(item.statement) is Statement, 'static certificate shape')
        statement = item.statement
        require(statement.old == current, 'static cover discontinuity')
        check_step(statement.old, statement.new)
        mass = statement.new.mass - statement.old.mass
        require(mass > 0 and mass.bit_length() - 1 < rank and statement.new.mass <= target.mass,
                'static cover ranks')
        require(check(statement, item.proof) is True, 'static cover certificate rejected')
        current, rank = statement.new, mass.bit_length() - 1
    require(current == target, 'incomplete static cover')
    return len(cover)


@dataclass(frozen=True)
class Query:
    old: State
    anchor: State
    old_cover: tuple
    anchor_cover: tuple | None
    bridge: tuple
    windows: tuple
    winner_payload: bytes | None = None


def latest_digest(statement, key, start, stop, packet):
    require(type(packet) is Window and type(packet.low) is int and type(packet.high) is int
            and 0 <= packet.high <= statement.count and packet.low == max(0, packet.high - 1)
            and packet.payloads == (), 'digest-only latest framing')
    high = packet.high
    last = min(statement.count, high + 1)
    opened = read_span(statement, packet.low, last, packet.proof)
    if high < statement.count:
        require(opened[-1][:2] >= (key, stop), 'latest upper successor')
    if not high:
        return ()
    candidate = opened[0]
    require(candidate[:2] < (key, stop), 'latest upper predecessor')
    return ((candidate[1], candidate[2]),) if candidate[0] == key and start <= candidate[1] < stop else ()


def verify_query(context, pinned, key, start, stop, packet, check, latest=False):
    return _verify_query(context, pinned, key, start, stop, packet, check, latest, verify_cover)


def _verify_query(context, pinned, key, start, stop, packet, check, latest, cover_checker):
    require(type(packet) is Query and type(packet.old) is State and type(packet.anchor) is State,
            'static query shape')
    old, anchor = packet.old, packet.anchor
    require(old.context == context and old.pin() == pinned, 'static original pin')
    require(type(key) is int and key >= 0 and type(start) is int and type(stop) is int
            and 0 <= start <= stop <= old.raw_count and type(latest) is bool, 'static original range')
    check_step(old, anchor)
    pieces = cover_checker(old, packet.old_cover, check)
    cover = packet.old_cover
    if old == anchor:
        require(packet.anchor_cover is None, 'duplicate static cover')
    else:
        pieces += cover_checker(anchor, packet.anchor_cover, check)
        cover = packet.anchor_cover
    require(old.mass.bit_length() == anchor.mass.bit_length()
            and old.mass <= anchor.mass < 2 * old.mass, 'static anchor age')
    require(type(packet.bridge) is tuple and len(packet.bridge) <= 2 * max(1, anchor.raw_count.bit_length()),
            'static source bridge framing')
    verify_prefix(context, 'raw', old.raw_count, old.raw_root,
                  anchor.raw_count, anchor.raw_root, packet.bridge)
    require(type(packet.windows) is tuple and len(packet.windows) == len(cover), 'catalog cover query count')
    answer = []
    for item, window in zip(cover, packet.windows):
        statement = item.statement
        needed = start < stop and start < statement.new.raw_count and stop > statement.old.raw_count
        if needed:
            answer.extend(latest_digest(statement, key, start, stop, window) if latest else
                          verify_window(statement, key, start, stop, window))
        else:
            require(window is None, 'nonintersecting catalog query')
    require(all(a[0] < b[0] for a, b in zip(answer, answer[1:])), 'cross-catalog output order')
    if latest and answer:
        ordinal, value = answer[-1]
        require(type(packet.winner_payload) is bytes
                and leaf_hash(context, 'raw', packet.winner_payload.hex()) == value,
                'global latest payload')
        return ((ordinal, packet.winner_payload),), pieces
    require(packet.winner_payload is None, 'unexpected latest payload')
    return tuple(answer), pieces
