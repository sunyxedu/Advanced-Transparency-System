"""Bind live key gaps and retained occurrence ranks to one immediately updated point array."""

from bisect import bisect_left, bisect_right
from copy import copy
from dataclasses import dataclass, replace
from functools import cached_property
from struct import pack

import birth_predecessors as keys
import causal_inventory as causal
from causal_inventory_lookup import checked_values
import checkpoint_manifest as manifest
import clocked_crt_batch as crt_batch
import clocked_crt_vector as crt_vector
from clocked_crt_openings import ProofSuite as CRTProofSuite
from crt_epoch_registry import Registry as ProductTable
from crt_fixed_basis import Reader as FixedReader, Table as FixedTable
import fixed_crt_batch as fixed_batch
import fixed_crt_vector as fixed_vector
from counted_occurrence_log import anchors
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import hash_row_forest as hashes
from hash_window_archive import ProofSuite as HashWindowProofSuite
from historic_key_catalog import Catalogs, SampledRanks
import historical_point_batch as joint_points
import historical_point_vector as vector
from online_page_membership import ProofSuite as PageProofSuite
import one_boundary_window as one
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
import versioned_slot_log as mapped
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Row:
    ordinal: int
    born: int
    key: int | None
    successor: int | None
    count: int
    last: int | None
    leaf: bytes | None
    chain: bytes

    def wire(self):
        return caps.encode([self.ordinal, self.born, mapped.key_bytes(self.key), mapped.key_bytes(self.successor),
                            self.count, self.last, self.leaf, self.chain])

    @classmethod
    def read(cls, wire, limit):
        v = caps.decode(wire)
        require(type(v) is list and len(v) == 8 and uint(v[0]) and v[0] < limit and uint(v[1])
                and uint(v[4]) and digest(v[7]), "invalid retained row")
        key, successor = mapped.key_value(v[2]), mapped.key_value(v[3])
        require(key is None or successor is None or key < successor, "invalid row interval")
        if key is None:
            require(v[4:7] == [0, None, None], "invalid sentinel history")
        else:
            require(v[4] > 0 and uint(v[5]) and v[5] < v[1] and digest(v[6]), "invalid occurrence history")
        return cls(v[0], v[1], key, successor, *v[4:])

    def event(self):
        return [self.count, self.last, self.leaf, self.chain]


@dataclass(frozen=True, slots=True)
class State:
    size: int
    raw: bytes
    continuation: bytes
    produced: int
    consumed: int
    pin: vector.Pin

    def wire(self, p):
        return caps.encode([p.context, self.size, self.raw, self.continuation, self.produced, self.consumed,
                            self.pin.version, self.pin.root])


class Profile:
    def __init__(self, origin, policy, initial_vm, source_identity, raw_capacity, radix, depth, group=None,
                 *, prime_bits=128, crt_registry=None, portable_rows=False):
        require(type(origin) is bytes and all(map(digest, (policy, initial_vm, source_identity))) and
                uint(raw_capacity) and 0 < raw_capacity < (1 << 31) - 1, "invalid original source profile")
        scope = caps.hashed(b'SR-source1', origin, policy, initial_vm, source_identity, pack('>Q', raw_capacity))
        require(type(portable_rows) is bool, "unknown row domain format")
        semantic = caps.hashed(b'SR-portable1', origin, policy, initial_vm, source_identity) if portable_rows else None
        if semantic is not None:
            scope = caps.hashed(b'SR-store1', scope, semantic)
        if crt_registry is None:
            self.points = vector.Suite(scope, radix, depth, group, prime_bits=prime_bits)
            self.point_archive, self.batcher = vector.Archive, joint_points
        elif isinstance(crt_registry, (FixedReader, FixedTable)):
            if isinstance(crt_registry, FixedReader):
                generated = FixedTable(ProductTable(crt_registry.products.schedule))
                require(generated.reader.identity == crt_registry.identity, "different deterministic CRT genesis setup")
                crt_registry = generated
            self.points = fixed_vector.Suite(scope, depth, crt_registry)
            self.point_archive, self.batcher = fixed_vector.Archive, fixed_batch
        else:
            self.points = crt_vector.Suite(scope, depth, crt_registry)
            self.point_archive, self.batcher = crt_vector.Archive, crt_batch
        if crt_registry is not None:
            require(radix == self.points.radix and (group is None or group.identity == self.points.group.identity),
                    "different registered CRT vector or group")
        self.context, self.policy, self.initial_vm = self.points.context, policy, initial_vm
        self.semantic_id = self.context if semantic is None else semantic
        self.capacity = raw_capacity
        self.trace = hashes.Profile(None, caps.hashed(b'SR-trace1', self.context), raw_capacity + 1)
        self.sentinel = Row(0, 0, None, None, 0, None, None, caps.hashed(b'SR-sent1', self.semantic_id))

    @cached_property
    def genesis(self):
        return State(0, TreeHash.empty, self.initial_vm, 1, 0, self.initial_vector().pin)

    def initial_vector(self):
        result = self.point_archive(self.points)
        result.write(0, self.points.defaults[0].root, self.tag(self.sentinel, None))
        return result

    def start(self, key):
        return caps.hashed(b'SR-start1', self.semantic_id, mapped.key_bytes(key))

    def event(self, key, rank, position, leaf, previous):
        chain = caps.hashed(b'SR-event1', self.semantic_id, mapped.key_bytes(key), pack('>QQ', rank, position), leaf, previous)
        return [rank, position, leaf, chain]

    def tag(self, row, death):
        require(death is None or uint(death) and row.born <= death, "invalid row death cutoff")
        return caps.hashed(b'SR-row1', self.context, row.wire(), caps.encode(death))

    def state_leaf(self, state):
        return caps.hashed(b'SR-issue1', state.wire(self))

    def valid(self, state):
        require(isinstance(state, State) and uint(state.size) and state.size <= self.capacity and digest(state.raw)
                and digest(state.continuation) and uint(state.consumed) and uint(state.produced)
                and state.consumed < state.produced <= self.points.capacity
                and isinstance(state.pin, vector.Pin) and uint(state.pin.version)
                and state.pin.version == state.produced + state.consumed,
                "incorrect original row state")
        if self.points.group is None:
            require(digest(state.pin.root), "invalid hash head")
        else:
            self.points.group.unit(state.pin.root)

    def initial_cut(self):
        history = hashes.Archive(self.trace)
        pin, _ = history.append(self.state_leaf(self.genesis))
        return causal.Cut(self.genesis, pin)

    def detached(self):
        """Retain the already authenticated genesis and small verifier parameters for CRT source replay."""
        require(isinstance(self.points, crt_vector.Suite), "detached CRT setup requested for a different suite")
        result = copy(self)
        result.genesis = self.genesis
        result.points = self.points.detached()
        return result


def replacements(p, row, key, pos, leaf, ordinal, end):
    require(row.ordinal < ordinal and row.born <= end and pos < end, "row not yet available")
    same = row.key == key
    require(same or (row.key is None or row.key < key) and (row.successor is None or key < row.successor),
            "incorrect original predecessor gap")
    require(not same or row.last < pos, "nonchronological key occurrence")
    rank = row.count + 1 if same else 1
    event = p.event(key, rank, pos, leaf, row.chain if same else p.start(key))
    new = Row(ordinal if same else ordinal + 1, end, key, row.successor, *event)
    return [new] if same else [replace(row, ordinal=ordinal, born=end, successor=key), new]


def batch_changes(p, old, frame, source, external):
    require(type(external) is list, "invalid external live rows")
    supplied = {}
    previous = -1
    for body in external:
        row = Row.read(body, old.produced)
        require(row.ordinal > previous, "repeated or unordered external row")
        supplied[row.ordinal] = row
        previous = row.ordinal
    retired = set()
    created = []

    def apply(key, pos, leaf, read, extra, end):
        index = caps.decode(read)
        require(extra is None and uint(index) and index < old.produced + len(created) and index not in retired,
                "repeat, future or malformed batch consumption")
        if index < old.produced:
            require(index in supplied, "missing external original row")
            row = supplied[index]
        else:
            row = created[index - old.produced]
        added = replacements(p, row, key, pos, leaf, old.produced + len(created), end)
        retired.add(index)
        created.extend(added)

    size, raw = causal.walk_source_fields(p, old, frame, source, apply)
    require(all(i in retired for i in supplied), "unused external original row")
    changes = [(i, p.tag(row, None), p.tag(row, size), 1) for i, row in supplied.items()]
    for row in created:
        dead = row.ordinal in retired
        changes.append((row.ordinal, p.points.defaults[0].root, p.tag(row, size if dead else None), 1 + int(dead)))
    return size, raw, old.produced + len(created), old.consumed + len(retired), changes


def verify(p, old, frame, packet):
    p.valid(old)
    fields = caps.decode(packet)
    if type(fields) is list and len(fields) == 4 and fields[0] == b'SRbatch1':
        _, source, external, proof = fields
        size, raw, ordinal, consumed, changes = batch_changes(p, old, frame, source, external)
        pin = p.batcher.verify(p.points, old.pin, old.produced, changes, proof)
        state = State(size, raw, frame.after, ordinal, consumed, pin)
        p.valid(state)
        return state
    pin, ordinal, consumed = old.pin, old.produced, old.consumed

    def apply(key, pos, leaf, previous, proofs, end):
        nonlocal pin, ordinal, consumed
        row = Row.read(previous, ordinal)
        added = replacements(p, row, key, pos, leaf, ordinal, end)
        require(type(proofs) is list and len(proofs) == 1 + len(added), "incorrect point transition count")
        pin = p.points.evaluate(pin, row.ordinal, p.tag(row, None), proofs[0], p.tag(row, end))
        for fresh, proof in zip(added, proofs[1:], strict=True):
            pin = p.points.evaluate(pin, fresh.ordinal, p.points.defaults[0].root, proof, p.tag(fresh, None))
        ordinal += len(added)
        consumed += 1

    size, raw = causal.walk_source_fields(p, old, frame, fields, apply)
    state = State(size, raw, frame.after, ordinal, consumed, pin)
    p.valid(state)
    return state


def verify_trace(p, old, frame, packet):
    v = caps.decode(packet)
    require(isinstance(old, causal.Cut) and type(v) is list and len(v) == 2, "invalid original issuance")
    new = verify(p, old.state, frame, v[0])
    return causal.Cut(new, hashes.advance(p.trace, old.history, p.state_leaf(new), v[1]))


class Archive:
    def __init__(self, profile, tree, records, *, indexed_discovery=False):
        self.p, self.tree, self.records = profile, tree, records
        self.points = profile.initial_vector()
        self.history = hashes.Archive(profile.trace)
        pin, _ = self.history.append(profile.state_leaf(profile.genesis))
        self.cuts = [causal.Cut(profile.genesis, pin)]
        self.packets = []
        self.rows = [profile.sentinel]
        self.deaths = [None]
        self.versions = {None: [(0, 0)]}
        self.positions, self.rank_rows = {}, {}
        self.keys = None
        self.time_bits = (profile.capacity+2).bit_length()
        self.catalogs = Catalogs(profile.points.radix, 256, self.time_bits) if indexed_discovery else None
        self.version_ranks = {None: SampledRanks(self.time_bits, [0])} if indexed_discovery else {}
        self.position_ranks = {}

    def append(self, frame, labels, *, joint=False):
        p, old = self.p, self.cuts[-1].state
        end = old.size + len(labels)
        require(labels and end <= p.capacity and end <= len(self.records), "invalid native source extent")
        records = self.records[old.size:end]
        source, _ = manifest.make(p.policy, old.size, records, labels, tree_catalogue=True)
        inputs = [source.count, list(source.roots), [[mapped.key_bytes(k), ref.encode()] for k, ref in source.rows]]
        mapped.manifest_rows(p, old, frame, inputs)
        positions = {}
        for i, (record, names) in enumerate(zip(records, labels, strict=True), old.size):
            for name in set(names):
                positions.setdefault(route(name), []).append((i, TreeHash.leaf(record)))
        require(positions.keys() == {k for k, _ in source.rows}, "mismatched original policy keys")
        key_tree, heads = self.keys, {}
        created, deaths, occurrences, groups = [], [], [], []
        external = {}
        empty = p.points.defaults[0].root
        with self.points.transaction():
            for key, _ in source.rows:
                items = []
                for pos, leaf in positions[key]:
                    prior = keys.at(key_tree, key, end)
                    row = heads[prior] if prior in heads else self.rows[self.versions[prior][-1][1]]
                    added = replacements(p, row, key, pos, leaf, old.produced + len(created), end)
                    proofs = [self.points.write(row.ordinal, p.tag(row, None), p.tag(row, end))]
                    deaths.append(row.ordinal)
                    if row.key != key:
                        key_tree = keys.insert(key_tree, key, end)
                    for fresh in added:
                        proofs.append(self.points.write(fresh.ordinal, empty, p.tag(fresh, None)))
                        created.append(fresh)
                        heads[fresh.key] = fresh
                    occurrences.append((key, pos, added[-1].ordinal))
                    if joint:
                        if row.ordinal < old.produced:
                            external[row.ordinal] = row.wire()
                        items.append([pos, leaf, caps.encode(row.ordinal), None])
                    else:
                        items.append([pos, leaf, row.wire(), proofs])
                groups.append(items)
            source_fields = [inputs, list(manifest.starting_peaks(self.tree, old.size)), groups]
            if joint:
                bodies = [external[i] for i in sorted(external)]
                *_, changes = batch_changes(p, old, frame, source_fields, bodies)
                calculated, proof = p.batcher.prove(self.points, old.pin, old.produced, changes)
                require(calculated == self.points.pin, "joint and individual source updates diverged")
                packet = caps.encode([b'SRbatch1', source_fields, bodies, proof])
            else:
                packet = caps.encode(source_fields)
            new = verify(p, old, frame, packet)
            require(new.raw == self.tree.at(end).root and new.pin == self.points.pin,
                    "native source differs from original chronology")
            pin, issuance = self.history.append(p.state_leaf(new))

        self.rows.extend(created)
        self.deaths.extend([None] * len(created))
        for ordinal in deaths:
            self.deaths[ordinal] = end
        for key, row in heads.items():
            if self.catalogs is not None:
                if key not in self.versions:
                    self.catalogs.add(key, end)
                    self.version_ranks[key] = SampledRanks(self.time_bits)
                self.version_ranks[key].append(end)
            self.versions.setdefault(key, []).append((end, row.ordinal))
        for key, position, ordinal in occurrences:
            self.positions.setdefault(key, []).append(position)
            self.rank_rows.setdefault(key, []).append(ordinal)
            if self.catalogs is not None:
                if key not in self.position_ranks:
                    self.position_ranks[key] = SampledRanks(self.time_bits)
                self.position_ranks[key].append(position)
        self.keys = key_tree
        self.cuts.append(causal.Cut(new, pin))
        self.packets.append(caps.encode([packet, issuance]))
        return self.cuts[-1]

    def past(self, earlier, later):
        require(0 <= earlier <= later < len(self.cuts), "unknown original issuance")
        start, stop = self.cuts[earlier].history.count, self.cuts[later].history.count
        return caps.encode([self.history.consistency(start, stop), self.history.opening(stop, start-1)])

    def opening(self, state, ordinal, point_index=None):
        row = self.rows[ordinal]
        actual = self.deaths[ordinal]
        death = actual if actual is not None and actual <= state.size else None
        index = self.points if point_index is None else point_index
        value, proof = index.open(state.pin, ordinal)
        require(value == self.p.tag(row, death), "different historical life annotation")
        return [row.wire(), death, proof]

    def query(self, cut, label, low, high, latest, *, at=None, point_index=None, single=False):
        state = cut.state
        view = cut if at is None else at
        require(uint(low) and uint(high) and low <= high <= view.state.size <= state.size and type(latest) is bool,
                "invalid original query window")
        key = route(label)
        prior = (self.catalogs.find(key, view.state.size) if self.catalogs is not None
                 else keys.at(self.keys, key, view.state.size))
        versions = self.versions[prior]
        selected_version = (self.version_ranks[prior].floor(view.state.size) if self.catalogs is not None
                            else bisect_right(versions, (view.state.size, 1 << 64)) - 1)
        ordinal = versions[selected_version][1]
        row = self.rows[ordinal]
        if prior != key:
            identity = self.opening(state, ordinal, point_index)
            if single:
                return caps.encode([b'SRone001', identity, one.GAP, None, []])
            return caps.encode([identity, None, None, [], []])
        positions = self.positions[key]
        if self.catalogs is not None:
            ranks_by_time = self.position_ranks[key]
            left = None if latest else min(row.count, ranks_by_time.floor(low-1)+1)
            right = min(row.count, ranks_by_time.floor(high-1)+1)
        else:
            left = None if latest else bisect_left(positions, low, 0, row.count)
            right = bisect_left(positions, high, 0, row.count)
        if single:
            index, mode, hint, values = one.make(key,low,high,latest,row,left,right,self.rank_rows[key],positions,
                                                 self.records,self.rows.__getitem__)
            return caps.encode([b'SRone001', self.opening(state,index,point_index), mode, hint, values])
        identity = self.opening(state, ordinal, point_index)
        ranks = [r for r in anchors(left, right, row.count) if r != row.count]
        opened = [self.opening(state, self.rank_rows[key][r-1], point_index) for r in ranks]
        selected = ([right] if right and positions[right-1] >= low else []) if latest else range(left+1, right+1)
        values = [[positions[r-1], self.records[positions[r-1]]] for r in selected]
        return caps.encode([identity, left, right, opened, values])


def checked_row(p, state, opening, page_proofs=None):
    require(type(opening) is list and len(opening) == 3, "invalid original row opening")
    body, death, proof = opening
    row = Row.read(body, state.produced)
    require(row.born <= state.size and (death is None or uint(death) and death <= state.size),
            "row annotation beyond the verified original state")
    if page_proofs is None:
        p.points.evaluate(state.pin, row.ordinal, p.tag(row, death), proof)
    else:
        require(isinstance(page_proofs, (PageProofSuite, CRTProofSuite, HashWindowProofSuite))
                and page_proofs.suite.context == p.points.context,
                "different historical page proof suite")
        page_proofs.verify(state.pin, row.ordinal, p.tag(row, death), proof)
    return row, death


def read(p, cut, size, raw, bridge, label, low, high, latest, packet, *, at=None, issuance=None, page_proofs=None):
    """The caller has authenticated the source cut. An earlier auxiliary view requires its issuance proof."""
    p.valid(cut.state)
    view = cut if at is None else at
    if at is not None:
        p.valid(at.state)
        causal.check_past(p, at, cut, issuance)
    require(uint(size) and uint(low) and uint(high) and low <= high <= size <= view.state.size
            and type(latest) is bool, "invalid original raw extent")
    verify_consistency(size, view.state.size, raw, view.state.raw, bridge)
    fields = caps.decode(packet)
    require(type(fields) is list and len(fields) == 5, "malformed original history answer")
    if fields[0] == b'SRone001':
        _, opening, mode, hint, values = fields
        row, death = checked_row(p, cut.state, opening, page_proofs)
        require(row.ordinal < view.state.produced, 'row outside requested historical high-water')
        return one.check(p,row,death,view.state.size,route(label),low,high,latest,mode,hint,values)
    identity, left, right, opened, values = fields
    require(type(opened) is list and type(values) is list, "malformed original boundary evidence")
    row, death = checked_row(p, cut.state, identity, page_proofs)
    require(row.born <= view.state.size and (death is None or view.state.size < death), "row not live at issued cutoff")
    key = route(label)
    if row.key != key:
        require((row.key is None or row.key < key) and (row.successor is None or key < row.successor)
                and left is None and right is None and not opened and not values, "invalid original key gap")
        return ()
    count = row.count
    require(uint(right) and right <= count and (left is None if latest else uint(left) and left <= right),
            "invalid original boundary ranks")
    ranks = [r for r in anchors(left, right, count) if r != count]
    require(len(ranks) == len(opened), "incorrect number of historic occurrence anchors")
    events = {count: row.event()}
    for rank, opening in zip(ranks, opened, strict=True):
        boundary, _ = checked_row(p, cut.state, opening, page_proofs)
        require(boundary.key == key and boundary.count == rank and boundary.last < view.state.size,
                "incorrect original rank anchor")
        events[rank] = boundary.event()
    return checked_values(p, key, count, low, high, latest, left, right, events, values)
