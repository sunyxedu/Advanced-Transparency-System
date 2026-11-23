"""Keep only a birth set and exact group partition; an authenticated group member licenses its own hint."""

from dataclasses import dataclass
from hashlib import sha256

from cochange_merkle_map import Ref, Session
from cochange_posting_index import refine, source_step, word
import external_prefix_caps as caps
from packed_digit_runs import require
import rfc_source_batch as rfc


@dataclass(frozen=True, slots=True)
class State:
    policy: bytes
    scope: bytes
    epoch: int
    size: int
    chain: bytes
    raw: bytes
    births: Ref
    groups: Ref

    def root(self):
        return sha256(b"CCless01" + self.policy + self.scope + word(self.epoch) + word(self.size) + self.raw
                      + self.chain + self.births.wire() + self.groups.wire()).digest()

    @classmethod
    def seed(cls, independently_verified):
        v = independently_verified
        return cls(v.policy, v.scope, v.epoch, v.size, v.chain, v.raw, v.owners, v.groups)


class Locator:
    """Untrusted honest-server hint index; old group hints require no list of every moved key at every split."""

    def __init__(self, initial, epoch):
        self.current = dict(initial)
        self.first = dict.fromkeys(initial, epoch)
        self.parents = {g: (epoch, None) for g in initial.values()}
        self.start = epoch

    def update(self, epoch, moves):
        for key, old, new in moves:
            gid = int.from_bytes(new, "big")
            origin = int.from_bytes(old, "big") if old is not None else None
            require(self.current.get(key) == origin
                    and self.parents.setdefault(gid, (epoch, origin)) == (epoch, origin), "incorrect honest split history")
            self.first.setdefault(key, epoch)
            self.current[key] = gid

    def at(self, key, epoch):
        require(epoch >= self.start, "hint history predates the true source checkpoint")
        if key not in self.first or self.first[key] > epoch:
            return None
        group = self.current[key]
        while self.parents[group][0] > epoch:
            group = self.parents[group][1]
            require(group is not None, "unknown original key birth")
        return group


def lookup(session, state, key, hint):
    if hint is None:
        require(session.find(state.births, key) is None, "registered key presented as absent")
        return None
    require(type(hint) is int and 0 <= hint < state.groups.count, "invalid historical cohort hint")
    encoded = session.find(state.groups, hint)
    require(encoded is not None, "missing certified cohort")
    value = session.find(Ref.read(encoded), key)
    require(value is not None, "key is not in the suggested group")
    return value


def transition(old, manifest, witness):
    require(type(old) is State and type(witness) in (tuple, list) and len(witness) == 5
            and witness[0] in (b"CLstep01", b"CLstep02"), "incorrect birth-set transition")
    mode, assigned, updates, raw_peaks, proof = witness
    changes, end, peaks, chain = source_step(old, manifest, updates, raw_peaks)
    session = Session(proof=proof)
    birth, groups, _, _ = refine(session, old.births, old.groups, changes, assigned, migrate_owners=False,
                                 batch_lookup=mode == b"CLstep02")
    session.finish()
    return State(old.policy, old.scope, old.epoch + 1, end, chain, rfc.fold([h for _, h in peaks]), birth, groups)


class Archive:
    def __init__(self, seed, nodes, current, peaks):
        self.nodes = nodes
        self.states = {seed.epoch: State.seed(seed)}
        self.latest = self.states[seed.epoch]
        self.locator = Locator(current, seed.epoch)
        self.peaks = tuple(peaks)

    def append(self, manifest, updates):
        old = self.latest
        raw_peaks = [h for _, h in self.peaks]
        changes, end, peaks, chain = source_step(old, manifest, updates, raw_peaks)
        assign = [self.locator.current.get(k) for k, _, _ in changes]
        writer = Session(store=self.nodes)
        births, groups, moves, counts = refine(writer, old.births, old.groups, changes, assign, migrate_owners=False,
                                               batch_lookup=True)
        new = State(old.policy, old.scope, old.epoch + 1, end, chain, rfc.fold([h for _, h in peaks]), births, groups)
        witness = [b"CLstep02", assign, updates, raw_peaks, writer.emitted]
        require(transition(old, manifest, caps.decode(caps.encode(witness))) == new, "different independently checked birth set")
        self.states[new.epoch] = self.latest = new
        self.peaks = peaks
        self.locator.update(new.epoch, moves)
        return witness, dict(**counts, opened=len(writer.emitted), created=writer.creations)
