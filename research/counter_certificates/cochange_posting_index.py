"""An authenticated, online refinement of keys that have always changed in the same original releases."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from cochange_merkle_map import EMPTY, Ref, Session
import compact_history_read as history
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_postings
import nested_terminal
from packed_digit_runs import require
import rfc_source_batch as rfc
from rfc_catalog_query import verify_consistency


def word(value):
    return pack(">Q", value)


def key_head(item):
    return None if item is None else sha256(b"NPBHEAD1" + item.encode()).digest()


def posting_updates(archives, rows):
    """Append each original occurrence group once and open the old per-key history."""
    result = []
    for key, ref in rows:
        head = archives.get(key)
        if head is None:
            head = archives[key] = nested_terminal.Archive()
        op = head.add(nested_postings.Node(ref))
        result.append(([history.item_wire(v) for v in op.prior], op.old, op.new))
    return result


@dataclass(frozen=True, slots=True)
class State:
    policy: bytes
    scope: bytes
    epoch: int
    size: int
    chain: bytes
    raw: bytes
    owners: Ref
    groups: Ref

    def root(self):
        return sha256(b"CCstate1" + self.policy + self.scope + word(self.epoch) + word(self.size) + self.raw
                      + self.chain + self.owners.wire() + self.groups.wire()).digest()


def genesis(policy, scope):
    require(len(policy) == len(scope) == 32, "invalid certified source type")
    return State(policy, scope, 0, 0, sha256(b"CPCHAIN0").digest(), TreeHash.empty, EMPTY, EMPTY)


def refine_partition(session,groups,rows,assignment,*,batch_lookup=False):
    """Check old members and build a partition. Its caller must authenticate new-name registration."""
    require(len(rows) == len(assignment) and len({v[0] for v in rows}) == len(rows), "wrong changed-key batch")
    old_count = groups.count
    by_group = defaultdict(list)
    births = []
    for (k, prior, new), g in zip(rows, assignment, strict=True):
        require(type(k) is int and 0 <= k < 1 << 256 and type(new) is bytes and len(new) == 32
                and (prior is None or type(prior) is bytes and len(prior) == 32), "invalid posting change")
        if prior is None:
            require(g is None, "source birth was placed in an existing group")
            births.append((k, new))
        else:
            require(type(g) is int and 0 <= g < old_count, "unlocated original posting extension")
            by_group[g].append((k, prior, new))
    top, moves = [], []
    fresh = old_count
    stats = dict(changed=len(rows), births=len(births), touched_groups=len(by_group), splits=0, moved=0)
    ordered_groups = sorted(by_group)
    located = session.find_many(groups, ordered_groups) if batch_lookup else None
    for g in ordered_groups:
        changed = by_group[g]
        original = located[g] if located is not None else session.find(groups, g)
        require(original is not None, "unknown posting group")
        group = Ref.read(original)
        changed.sort()
        d = len(changed)
        require(d <= group.count, "a source group was overfilled")
        if d < group.count and 2 * d <= group.count:
            # The new child gets the changed minority; every unchanged key keeps its group ID.
            rest = session.update(group, [(k, old, None) for k, old, _ in changed])
            staying = rest
            moving = [(k, new) for k, _, new in changed]
        else:
            # The entire old group costs at most twice the actual original changes in this case.
            expected = {k: old for k, old, _ in changed}
            moving = []
            for k, old in session.enumerate(group):
                if k in expected:
                    require(expected.pop(k) == old, "wrong previous terminal in full group")
                else:
                    moving.append((k, old))
            require(not expected, "the purported group omitted a changed source key")
            staying = session.build([(k, new) for k, _, new in changed])
        top.append((g, original, staying.wire()))
        if moving:
            top.append((fresh, None, session.build(moving).wire()))
            moves.extend((k, word(g), word(fresh)) for k, _ in moving)
            stats["splits"] += 1
            stats["moved"] += len(moving)
            fresh += 1
    if births:
        births.sort()
        top.append((fresh, None, session.build(births).wire()))
        moves.extend((k, None, word(fresh)) for k, _ in births)
        fresh += 1
    top.sort()
    if fresh != old_count:
        groups = session.update(groups, top)
    else:
        groups = session.replace(groups, top)
    moves.sort()
    require(groups.count == fresh, "inconsistent online cohort count")
    return groups,moves,stats,births


def refine(session, owners, groups, rows, assignment, *, migrate_owners=True, batch_lookup=False):
    """Rows are complete authenticated (key, prior posting commitment, next posting commitment) changes."""
    groups,moves,stats,births = refine_partition(session,groups,rows,assignment,batch_lookup=batch_lookup)
    if migrate_owners:
        owners = session.update(owners, moves) if births else session.replace(owners, moves)
    elif births:
        owners = session.update(owners, [(k, None, word(0)) for k, _ in births])
    return owners, groups, moves, stats


def source_step(state, manifest, updates, prior_peaks):
    require(manifest.policy == state.policy and manifest.base == state.size and 0 < manifest.count < 1 << 32
            and len(updates) == len(manifest.rows), "wrong source phase or typed group extensions")
    rows = []
    for (k, ref), update in zip(manifest.rows, updates, strict=True):
        require(len(update) == 3, "invalid original posting extension")
        proof = nested_terminal.Update(tuple(history.item_from(x) for x in update[0]), update[1], update[2])
        old, new = nested_terminal.advance(ref, proof)
        rows.append((k, key_head(old), key_head(new)))
    end = state.size + manifest.count
    sizes = [1 << b for b in reversed(range(state.size.bit_length())) if state.size >> b & 1]
    require(len(sizes) == len(prior_peaks) and all(type(h) is bytes and len(h) == 32 for h in prior_peaks)
            and rfc.fold(prior_peaks) == state.raw, "incorrect prior signed raw frontier")
    peaks = list(zip(sizes, prior_peaks, strict=True))
    for width, leaf in zip(rfc.aligned_widths(state.size, end), manifest.roots, strict=True):
        rfc.push_aligned(peaks, width, leaf)
    chain = sha256(b"CPCHAIN1" + state.chain + manifest.statement()).digest()
    return rows, end, tuple(peaks), chain


def transition(old, manifest, witness):
    require(type(witness) in (tuple, list) and len(witness) == 5 and witness[0] == b"CCstep01",
            "incorrect cochange transition version")
    _, assigned, updates, raw_peaks, proof = witness
    rows, end, peaks, chain = source_step(old, manifest, updates, raw_peaks)
    session = Session(proof=proof)
    owners, groups, _, _ = refine(session, old.owners, old.groups, rows, assigned)
    session.finish()
    return State(old.policy, old.scope, old.epoch + 1, end, chain, rfc.fold([h for _, h in peaks]), owners, groups)


def lookup(session, state, key):
    label = session.find(state.owners, key)
    if label is None:
        return None
    require(len(label) == 8, "bad native group ID")
    g = int.from_bytes(label, "big")
    group = session.find(state.groups, g)
    require(group is not None, "missing authenticated posting group")
    value = session.find(Ref.read(group), key)
    require(value is not None, "group does not contain its registered key")
    return value


class Archive:
    def __init__(self, policy, scope):
        self.states = [genesis(policy, scope)]
        self.nodes = {}
        self.membership = {}
        self.postings = {}
        self.peaks = ()

    def append(self, manifest):
        old = self.states[-1]
        updates = posting_updates(self.postings, manifest.rows)
        raw_peaks = [h for _, h in self.peaks]
        rows, end, peaks, chain = source_step(old, manifest, updates, raw_peaks)
        assigned = [self.membership.get(k) for k, _, _ in rows]
        writer = Session(store=self.nodes)
        owners, groups, moves, stats = refine(writer, old.owners, old.groups, rows, assigned)
        new = State(old.policy, old.scope, old.epoch + 1, end, chain, rfc.fold([h for _, h in peaks]), owners, groups)
        witness = [b"CCstep01", assigned, updates, raw_peaks, writer.emitted]
        require(transition(old, manifest, caps.decode(caps.encode(witness))) == new, "mismatched producer/receiver states")
        self.membership.update((k, int.from_bytes(group, "big")) for k, _, group in moves)
        self.states.append(new)
        self.peaks = peaks
        stats.update(created=writer.creations, opened=len(writer.emitted), nodes=len(self.nodes))
        return witness, stats

    def query(self, original, request):
        epoch, pin, _, name, low, high, latest, _ = request
        data = caps.decode(original.query(epoch, pin, name, low, high, latest))
        tag, bridge, claim, original_path, operations, values = data
        item = original_path[0] if len(original_path) == 2 else None
        session = Session(store=self.nodes)
        require(lookup(session, self.states[epoch], route(name)) == key_head(history.item_from(item)),
                "original posting and derived directory disagree")
        return caps.encode([b"CCquery1", tag, bridge, claim, item, operations, values, session.emitted])


def read(state, pinned_derived_root, original_view, request, packet):
    """The original (size,raw,aux) view is independently authenticated under its actual issuer."""
    epoch, pin, raw, name, low, high, latest, aux = request
    require(state.root() == pinned_derived_root and original_view == (state.size, state.raw, aux)
            and state.epoch == epoch and 0 <= low <= high <= pin <= state.size and type(latest) is bool,
            "different original or derived checkpoint, or invalid raw window")
    marker, version, bridge, claim, value, ops, values, opening = caps.decode(packet)
    require(marker == b"CCquery1" and version in (b"CPQUERY1", b"CPQUERY2") and type(bridge) is bytes
            and len(bridge) % 32 == 0 and (claim is None or latest and type(claim) is int and low <= claim < high),
            "incorrect native occurrence window")
    verify_consistency(pin, state.size, raw, state.raw, tuple(bridge[i:i+32] for i in range(0, len(bridge), 32)))
    session = Session(proof=opening)
    item = history.item_from(value)
    require(lookup(session, state, route(name)) == key_head(item), "unbound occurrence history")
    session.finish()
    result = history.read((item.ref,) if item else (), low if claim is None else claim, high, ops, values,
                          4 * (1 + state.size.bit_length()) + 32, 1 if version == b"CPQUERY1" else 2)
    require(not latest or (not result if claim is None else len(result) == 1 and result[0][0] == claim),
            "latest occurrence was omitted")
    return result
