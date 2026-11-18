"""Check a public raw batch from an already verified original checkpoint."""

from dataclasses import dataclass
import json

import check_selective_raw as raw
from linear_belt import Topology
from live_row_bitmap import require
from live_row_source import chronological, event_row


def walk(count, positions, outside, inside, join):
    """Traverse the public belt shape with a monotone cursor over sorted targets."""
    topology = Topology(count)
    targets = iter(positions)
    upcoming = next(targets, count)
    require(type(upcoming) is int and 0 <= upcoming <= count, "target position")

    def visit(node):
        nonlocal upcoming
        if upcoming >= node.end:
            return outside(node, topology)
        if node.count == 1:
            require(node.start == upcoming, "target order")
            prior, upcoming = upcoming, next(targets, count)
            require(type(upcoming) is int and prior < upcoming <= count, "target order")
            return inside(prior)
        left, right = topology.children(node)
        return join(visit(left), visit(right))

    return visit(topology.root)


def opening(store, count, positions):
    if not positions:
        return ()
    siblings = []
    def save(node, topology):
        siblings.append(store.hash_node_linear(node, topology))
    walk(count, positions, save, lambda _: None, lambda a, b: None)
    return tuple(siblings)


def verify_leaves(domain, count, root, positions, bodies, proof):
    require(type(proof) is tuple and len(positions) == len(bodies), "opening shape")
    if not positions:
        require(not proof, "trailing hashes")
        return
    require(0 <= positions[0] <= positions[-1] < count, "target bounds")
    siblings, data = iter(proof), iter(bodies)
    end = object()
    def outside(node, topology):
        value = next(siblings, end)
        require(type(value) is bytes and len(value) == 32, "missing sibling")
        return value
    def inside(position):
        value = next(data, end)
        require(type(value) is bytes, "missing leaf")
        return domain.leaf(value)
    got = walk(count, positions, outside, inside, domain.join)
    require(got == root and next(siblings, end) is end and next(data, end) is end, "leaf root mismatch")


@dataclass(frozen=True)
class Transition:
    raws: tuple
    hints: tuple
    old_rows: tuple
    old_paths: tuple
    raw_suffix: tuple
    row_suffix: tuple
    chronology: object
    flags: object


def prove(writer, old, new):
    chronology = writer.extension(old, new)
    hints = tuple(writer.hints[old.events:new.events])
    external = sorted(i for i in hints if i < old.rows)
    return Transition(tuple(writer.raw.items[old.raw_count:new.raw_count]), hints,
                      tuple(writer.rows.items[i] for i in external),
                      opening(writer.rows, old.rows, external),
                      opening(writer.raw, new.raw_count, range(old.raw_count, new.raw_count)),
                      opening(writer.rows, new.rows, range(old.rows, new.rows)), chronology,
                      writer.flags.open(old.flags, hints))


def verify(suite, mapper, old, new, proof):
    """The caller pins a valid old state and the intended new branch/checkpoint."""
    suite.check(old)
    suite.check(new)
    require(old.sequence < new.sequence and type(proof) is Transition, "transition endpoint")
    chronological(suite, old, new, proof.chronology)
    require(type(proof.raws) is tuple and len(proof.raws) == new.raw_count-old.raw_count and
            type(proof.hints) is tuple and len(proof.hints) == new.events-old.events and
            type(proof.old_rows) is tuple, "transition length")
    require(all(type(i) is int and 0 <= i < new.rows for i in proof.hints), "input row ordinal")
    suite.bitmap.verify(old.flags, new.flags, proof.hints, proof.flags, consume=True)
    external = sorted(i for i in proof.hints if i < old.rows)
    verify_leaves(suite.rows, old.rows, old.row_root, external, proof.old_rows, proof.old_paths)
    old_rows = dict(zip(external, map(json.loads, proof.old_rows)))
    verify_leaves(suite.raw, new.raw_count, new.raw_root,
                  range(old.raw_count, new.raw_count), proof.raws, proof.raw_suffix)
    events, slots = old.events, old.slots
    fresh = []
    for raw_position, blob in enumerate(proof.raws, old.raw_count):
        ordered = sorted({raw.key_for(suite.config['mapper_id'], label) for label in mapper(blob)})
        raw_hash = suite.raw.leaf(blob).hex()
        for j, key in enumerate([raw.MARKER, *ordered]):
            require(events < new.events, "missing hint")
            hint = proof.hints[events-old.events]
            require(hint < old.rows+len(fresh), "future input row")
            previous = old_rows[hint] if hint < old.rows else fresh[hint-old.rows]
            existing = previous['key'] == key
            if not existing:
                require((previous['key'] is None or previous['key'] < key) and
                        (previous['next'] is None or key < previous['next']), "false insertion gap")
            fresh.append(event_row(suite, key, previous, existing, previous['slot'] if existing else slots,
                                   events, raw_position, j-1 if j else len(ordered), raw_hash))
            if not existing:
                slots += 1
                fresh.append(dict(previous, kind='repair', next=key))
            events += 1
    require((events, slots, old.rows+len(fresh)) == (new.events, new.slots, new.rows), "derived counts")
    verify_leaves(suite.rows, new.rows, new.row_root, range(old.rows, new.rows),
                  list(map(raw.canonical, fresh)), proof.row_suffix)


class Validated:
    """A reader may extend only a previously checked state, starting at canonical genesis."""

    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.known = {suite.genesis.identity()}

    def require(self, cp):
        self.suite.check(cp)
        require(cp.identity() in self.known, "no validation path from genesis")

    def extend(self, old, new, proof):
        self.require(old)
        verify(self.suite, self.mapper, old, new, proof)
        self.known.add(new.identity())


class SignedHistory:
    def __init__(self, validated, scheme, public_key, signatures):
        require(type(public_key) is bytes and len(public_key) == scheme.key_bytes, "pinned origin")
        self.validated, self.scheme, self.public_key = validated, scheme, public_key
        self.signatures = signatures

    def require(self, cp):
        self.validated.require(cp)
        if cp != self.validated.suite.genesis:
            identity = cp.identity()
            signature = self.signatures.get(identity)
            require(type(signature) is bytes and len(signature) == self.scheme.sig_bytes and
                    self.scheme.verify(self.public_key, identity, signature), "origin signature")
