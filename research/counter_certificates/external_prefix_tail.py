"""Keep a canonical unfinished raw block separate from the forest of completed proof intervals."""

import checkpoint_manifest as manifest
import checkpoint_service as service
import checkpoint_wire
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
import nested_postings as history
from packed_digit_runs import require
import rfc_source_batch as rfc


def proof_context(context, block_rows):
    return caps.hashed(b"CAPROWS2", context, block_rows.to_bytes(4, "big"))


class CanonicalRows:
    def __init__(self, directory, block_rows):
        require(directory.shared_raw and directory.state.size == 0 and directory.mode in (4,9),
                "expected an empty canonical directory over an original log")
        require(type(block_rows) is int and 1 <= block_rows <= 1 << 20, "invalid local block size")
        self.directory = directory
        self.block_rows = block_rows
        self.base = directory.state
        self.mapping = self.base.mapping
        self.rows = []
        self.body = bytearray()
        self.published = None

    def push(self, record, names):
        require(type(record) is bytes and len(self.rows) < self.block_rows, "invalid original append")
        ordinal = self.base.size+len(self.rows)
        leaf = TreeHash.leaf(record)
        names = tuple(sorted(set(names)))
        require(all(map(key_bytes, names)), "invalid original mapped name")
        atom = history.Node.single(ordinal, leaf)
        incoming = [(route(key), atom) for key in names]
        require(len({key for key, _ in incoming}) == len(incoming), "routed full-key collision")
        if incoming:
            self.mapping = self.directory._directory_packet(self.body, incoming)
        self.rows.append((record, names, leaf))
        self.published = None

    def materialize(self):
        """Build the RFC root at a required cut; per-row directory transitions are already recorded."""
        require(self.rows, "no unfinished raw block")
        if self.published is not None:
            return self.published
        records, names, leaves = zip(*self.rows)
        m, nodes = manifest.from_leaves(self.directory.policy, self.base.size, leaves, names)
        peaks = manifest.starting_peaks(self.directory.tree, self.base.size)
        tape = checkpoint_wire.prefix(self.directory.mode, self.base, m, peaks, m.statement())
        service.refined_source_prefix(tape, m, nodes, 1)
        tape.extend(self.body)
        raw = rfc.append(self.base.size, self.base.raw, peaks, m.count, rfc.phase(m.base, m.count), m.roots)
        new = service.State(self.base.size+m.count, raw, self.mapping)
        witness = caps.encode([self.base.encode(), new.encode(), list(records), bytes(tape)])
        self.directory.state = new
        self.published = new, witness
        return self.published

    def seal(self, state):
        require(len(self.rows) == self.block_rows and self.published is not None
                and self.published[0] == state, "incomplete raw block")
        self.base = state
        self.rows.clear()
        self.body.clear()
        self.published = None


class OriginalArchive:
    def __init__(self, context, directory, block_rows):
        self.context = context
        self.rows = CanonicalRows(directory, block_rows)
        self.states = {0: self.rows.base}
        self.caps = caps.Archive(proof_context(context, block_rows), boundaries.state_digest(context, self.rows.base),
                                 witness_bound=True)

    def append(self, record, names):
        self.rows.push(record, names)
        if len(self.rows.rows) == self.rows.block_rows:
            state, witness = self.rows.materialize()
            self.caps.append(boundaries.state_digest(self.context, state), witness)
            self.states[self.caps.count] = state
            self.states = {i: self.states[i] for i in (0, *(g.header.span.hi for g in self.caps.groups))}
            self.rows.seal(state)

    def publish(self):
        partial = bool(self.rows.rows)
        tail = None
        headers = [g.header for g in self.caps.groups]
        states = self.states
        if partial:
            state, witness = self.rows.materialize()
            tail = self.caps.tail_group(boundaries.state_digest(self.context, state), witness)
            headers.append(tail.header)
            states = {**states, tail.header.span.hi: state}
        else:
            state = self.rows.base
        opening = boundaries.evidence(headers, states, self.rows.directory.tree, provisional=partial)
        return state, self.caps.publish(boundary=opening, tail=tail)


def verify(context, initial, block_rows, n, packet, check_atom):
    require(type(block_rows) is int and 1 <= block_rows <= 1 << 20 and type(n) is int and 0 < n < 1 << 64,
            "invalid original pin or raw block size")
    size, tail = divmod(n, block_rows)
    def check_boundaries(headers, data):
        states = boundaries.check(context, headers, data, provisional=bool(tail), atom_rows=block_rows)
        require(states[-1].size == n, "wrong externally requested raw length")
    return caps.verify(proof_context(context, block_rows), initial, size+bool(tail), packet, check_atom,
                       check_boundaries=check_boundaries, provisional=bool(tail))
