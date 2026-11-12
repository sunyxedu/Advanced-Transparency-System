"""Finite checks for the precertified-source-key research derivation.

Run: python3 -m research.geometric_history.check_precertified_keys

Calendars use abstract bounded work, not cryptographic timings. Ed25519 is a
non-PQ stand-in for the generic signature interface. Independent ephemeral
fixture keys are never printed. Removing Python references models logical
deletion only: this code does NOT provide secure memory erasure or a production
key store. It implements neither the proposed lattice compiler nor a full log.
"""

from collections import deque
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import combinations, product
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)


CONTEXT = "precertified-source-component-v1"


def frame(tag, *values):
    return json.dumps([CONTEXT, tag, values], separators=(",", ":")).encode()


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                        serialization.PublicFormat.Raw)


def checked(key, signature, message):
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
    except (InvalidSignature, ValueError) as error:
        raise ValueError("invalid signature") from error


def reject(call):
    try:
        call()
    except (ValueError, KeyError):
        return
    raise AssertionError("invalid operation accepted")


@dataclass(frozen=True)
class Packet:
    role: int
    scale: int
    block_size: int
    block: int
    period_key: bytes
    key_cert: bytes
    root: str
    data_sig: bytes

    def key_message(self):
        return frame("period-key", self.role, self.scale, self.block_size,
                     self.block, (self.block + 2) * self.block_size,
                     self.period_key.hex(), "Ed25519-fixture")

    def data_message(self):
        return frame("source-block", self.role, self.scale, self.block_size,
                     self.block, self.root)


class FlatRole:
    def __init__(self, role, scale, block_size):
        if scale < 4 or scale & (scale - 1) or block_size < 1:
            raise ValueError("invalid fixture generation")
        self.role, self.scale, self.block_size = role, scale, block_size
        self.master = Ed25519PrivateKey.generate()
        self.master_key = public(self.master)
        self.periods, self.templates, self.decisions = {}, {}, {}
        for j in range((4 * scale + block_size - 1) // block_size):
            key = Ed25519PrivateKey.generate()
            packet = Packet(role, scale, block_size, j, public(key), b"", "", b"")
            self.templates[j] = replace(
                packet, key_cert=self.master.sign(packet.key_message()))
            self.periods[j] = key

    def seal(self):
        if self.master is None:
            raise ValueError("already sealed")
        self.master = None  # Logical deletion only; no physical-erasure claim.

    def close(self, block, root, fail=False):
        if self.master is not None:
            raise ValueError("unsealed master")
        if block in self.decisions:
            prior_root, packet = self.decisions[block]
            if root != prior_root:
                raise ValueError("immutable period decision")
            return packet
        key = self.periods.pop(block)
        packet = replace(self.templates[block], root=root)
        result = None if fail else replace(
            packet, data_sig=key.sign(packet.data_message()))
        self.decisions[block] = root, result
        return result

    def expose(self):
        # Represents exactly the still-live logical keys, not a process dump.
        return dict(self.periods)


@dataclass(frozen=True)
class Vote:
    role: int
    master_hash: str
    enabled: bool
    signature: bytes = b""


@dataclass(frozen=True)
class Checkpoint:
    cut: int
    core: str
    scale: int
    block_size: int
    votes: tuple[Vote, ...]

    def vote_message(self, vote):
        return frame("checkpoint-vote", self.cut, self.core, self.scale,
                     self.block_size, vote.role, vote.master_hash, vote.enabled)

    def pin(self):
        metadata = [(v.role, v.master_hash, v.enabled) for v in self.votes]
        return sha256(frame("pin", self.cut, self.core, self.scale,
                            self.block_size, metadata)).hexdigest()


def authenticate(cp, identity_keys, q, expected_pin=None):
    if expected_pin is not None and cp.pin() != expected_pin:
        raise ValueError("original checkpoint metadata changed")
    roles = [v.role for v in cp.votes]
    if len(roles) != q or roles != sorted(set(roles)):
        raise ValueError("bad checkpoint quorum")
    if not 3 * cp.scale // 2 <= cp.cut < 3 * cp.scale:
        raise ValueError("wrong generation at this source cut")
    for vote in cp.votes:
        checked(identity_keys[vote.role], vote.signature, cp.vote_message(vote))
    return cp.pin()


def verify_source(cp, expected_pin, masters, packets, faults, root):
    if cp.pin() != expected_pin:
        raise ValueError("original pin mismatch")
    if len(packets) != faults + 1:
        raise ValueError("wrong source threshold")
    roles = [p.role for p in packets]
    if roles != sorted(set(roles)):
        raise ValueError("duplicate or unsorted source roles")
    original = {v.role: v for v in cp.votes}
    blocks = {p.block for p in packets}
    if len(blocks) != 1:
        raise ValueError("mixed source blocks")
    for packet in packets:
        vote = original.get(packet.role)
        if vote is None or not vote.enabled:
            raise ValueError("role/master not in original checkpoint")
        master = masters[packet.role]
        if sha256(master).hexdigest() != vote.master_hash:
            raise ValueError("different master key")
        if (packet.scale, packet.block_size) != (cp.scale, cp.block_size):
            raise ValueError("different generation")
        if packet.block < 0 or (packet.block + 2) * cp.block_size > cp.cut:
            raise ValueError("block not eligible at original cut")
        if packet.root != root:
            raise ValueError("different source root")
        checked(master, packet.key_cert, packet.key_message())
        checked(packet.period_key, packet.data_sig, packet.data_message())


def check_certificates():
    scale, size, cut, old, future, failed = 64, 4, 128, 20, 34, 21
    roles = {i: FlatRole(i, scale, size) for i in range(4)}
    identities = {i: Ed25519PrivateKey.generate() for i in roles}
    identity_public = {i: public(k) for i, k in identities.items()}
    # Explicitly unsafe controls retain copies outside the modelled key vault.
    unsafe_masters = {i: roles[i].master for i in (0, 1)}
    unsafe_old = {i: roles[i].periods[old] for i in (0, 1)}
    root = sha256(frame("genuine-source", old)).hexdigest()
    false_root = sha256(frame("different-source", old)).hexdigest()
    reject(lambda: roles[0].close(old, root))
    for role in roles.values():
        role.seal()
        for j in range(cut // size - 1):
            role.close(j, root if j == old else sha256(frame("block", j)).hexdigest(),
                       fail=(j == failed))
    votes = tuple(Vote(i, sha256(roles[i].master_key).hexdigest(), True)
                  for i in (0, 1, 2))
    cp = Checkpoint(cut, sha256(frame("fixed-original-source", cut)).hexdigest(),
                    scale, size, votes)
    cp = replace(cp, votes=tuple(replace(v, signature=identities[v.role].sign(
        cp.vote_message(v))) for v in votes))
    pin = authenticate(cp, identity_public, 3)
    masters = {i: r.master_key for i, r in roles.items()}
    genuine = tuple(roles[i].decisions[old][1] for i in (0, 1))
    verify_source(cp, pin, masters, genuine, 1, root)
    leaks = {i: r.expose() for i, r in roles.items()}
    assert all(old not in leak and failed not in leak and future in leak
               for leak in leaks.values())
    for r in roles.values():
        assert r.master is None
        assert r.close(failed, sha256(frame("block", failed)).hexdigest()) is None
        reject(lambda r=r: r.close(failed, false_root))

    negative = 0

    def bad(call):
        nonlocal negative
        reject(call)
        negative += 1

    bad(lambda: verify_source(cp, pin, masters, genuine, 1, false_root))
    changed = tuple(replace(p, root=false_root) for p in genuine)
    bad(lambda: verify_source(cp, pin, masters, changed, 1, false_root))
    bad(lambda: verify_source(cp, pin, masters, (genuine[0], genuine[0]), 1, root))
    outside = (genuine[0], roles[3].decisions[old][1])
    bad(lambda: verify_source(cp, pin, masters, outside, 1, root))
    wrong_masters = dict(masters)
    wrong_masters[0] = public(Ed25519PrivateKey.generate())
    bad(lambda: verify_source(cp, pin, wrong_masters, genuine, 1, root))
    bad(lambda: verify_source(cp, pin, masters,
                             tuple(replace(p, scale=2 * scale) for p in genuine), 1, root))
    bad(lambda: verify_source(cp, pin, masters, genuine[:1], 1, root))
    bad(lambda: verify_source(cp, pin, masters,
                             (replace(genuine[0], key_cert=genuine[1].key_cert),
                              genuine[1]), 1, root))

    # Future-period keys can sign: their period's certificate is genuine.
    future_packets = []
    for i in (0, 1):
        p = replace(roles[i].templates[future], root=false_root)
        p = replace(p, data_sig=leaks[i][future].sign(p.data_message()))
        checked(masters[i], p.key_cert, p.key_message())
        checked(p.period_key, p.data_sig, p.data_message())
        future_packets.append(p)
    bad(lambda: verify_source(cp, pin, masters, tuple(future_packets), 1, false_root))
    # Relabel and re-sign with that available future key. The key cert must fail.
    relabelled = []
    for p in future_packets:
        p = replace(p, block=old)
        relabelled.append(replace(p, data_sig=leaks[p.role][future].sign(p.data_message())))
    bad(lambda: verify_source(cp, pin, masters, tuple(relabelled), 1, false_root))

    # Exposed identity keys can authenticate a DIFFERENT pin, not the original.
    alternative_master = public(Ed25519PrivateKey.generate())
    alternate_votes = tuple(replace(v, master_hash=sha256(alternative_master).hexdigest())
                            for v in cp.votes)
    alternate = replace(cp, votes=alternate_votes)
    alternate = replace(alternate, votes=tuple(replace(v, signature=identities[v.role].sign(
        alternate.vote_message(v))) for v in alternate.votes))
    assert authenticate(alternate, identity_public, 3) != pin
    bad(lambda: authenticate(alternate, identity_public, 3, pin))
    bad(lambda: verify_source(alternate, pin, masters, genuine, 1, root))
    disabled = replace(cp, votes=tuple(replace(v, enabled=False) if v.role == 0 else v
                                       for v in cp.votes))
    bad(lambda: verify_source(disabled, disabled.pin(), masters, genuine, 1, root))

    # Both controls pass: master and period-key erasure are distinct necessities.
    retained_master_packets, retained_period_packets = [], []
    for i in (0, 1):
        replacement = Ed25519PrivateKey.generate()
        p = replace(genuine[i], period_key=public(replacement), root=false_root)
        p = replace(p, key_cert=unsafe_masters[i].sign(p.key_message()))
        retained_master_packets.append(replace(p, data_sig=replacement.sign(p.data_message())))
        p = replace(genuine[i], root=false_root)
        retained_period_packets.append(replace(p, data_sig=unsafe_old[i].sign(p.data_message())))
    verify_source(cp, pin, masters, tuple(retained_master_packets), 1, false_root)
    verify_source(cp, pin, masters, tuple(retained_period_packets), 1, false_root)

    # Isolate why a future-index certificate is different: the exposed future
    # key signs a new semantic assertion under its valid precertified public key.
    omitted_position = cut - 3
    statement = frame("later-index", cut + 16, "omits-old-position", omitted_position)
    future_sig = leaks[0][future].sign(statement)
    checked(masters[0], roles[0].templates[future].key_cert,
            roles[0].templates[future].key_message())
    checked(roles[0].templates[future].period_key, future_sig, statement)
    return dict(valid_source_quorum=True, logical_past_keys_absent=True,
                malformed_packets_rejected=negative, failed_jobs_memoized=4,
                retained_master_control_accepts=True, retained_period_control_accepts=True,
                future_assertion_signature_accepts=True, future_source_eligibility_rejects=True,
                physical_erasure_tested=False, pq_implementation=False)


def check_quorums():
    cases = 0
    for a in range(1, 11):
        for f in range(a):
            for q in range(1, a + 1):
                if not (q > f and q <= a - f and 2 * q > a + f):
                    continue
                assert q > 2 * f
                for signers in combinations(range(a), q):
                    for faulty in combinations(range(a), f):
                        honest = set(signers) - set(faulty)
                        assert len(honest) >= f + 1
                        for subset in combinations(signers, f + 1):
                            assert set(subset) & honest
                        cases += 1
    return cases


class Calendar:
    """One geometric generation, abstract single-operation service workers."""
    def __init__(self, scale, block, setup, pre, data, secret):
        assert scale >= max(block, 4) and scale & (scale - 1) == 0
        assert block >= 32 * max(setup, pre, data, secret, 1)
        self.s, self.b, self.data, self.secret = scale, block, data, secret
        self.j, self.activation, self.retire = 5 * scale // 4, 3 * scale // 2, 3 * scale
        self.capacity = (4 * scale + block - 1) // block
        self.pre_left = setup + self.capacity * pre
        # Bulk catch-up and retirement are contiguous ranges. Their descriptors
        # must not allocate one queue entry per key at a boundary tick.
        self.bulk_next = self.bulk_limit = self.bulk_left = 0
        self.garbage_next = self.capacity
        self.garbage_left = 0
        self.live = deque()
        self.closed, self.disposed = set(), set()
        self.sealed = False
        self.used_work = 0
        self.eligible_checks = 0

    def step(self, cut):
        work = 0
        if self.s < cut <= self.j and self.pre_left:
            self.pre_left -= 1
            work += 1
        if cut == self.j:
            assert self.pre_left == 0
            self.sealed = True
            self.bulk_limit = self.j // self.b
            self.bulk_left = self.data if self.bulk_limit else 0
        if self.j < cut < self.retire and cut % self.b == 0:
            self.live.append([cut // self.b - 1, self.data])
        if cut > self.j and self.bulk_next < self.bulk_limit:
            work += 1
            self.bulk_left -= 1
            if self.bulk_left == 0:
                assert self.bulk_next not in self.closed
                self.closed.add(self.bulk_next)
                self.bulk_next += 1
                self.bulk_left = self.data if self.bulk_next < self.bulk_limit else 0
        if cut > self.j and self.live:
            work += 1
            self.live[0][1] -= 1
            if self.live[0][1] == 0:
                job, _ = self.live.popleft()
                assert job not in self.closed
                self.closed.add(job)  # Success OR terminal failure deletes it.
        if self.activation <= cut < self.retire:
            assert self.sealed and self.bulk_next == self.bulk_limit
            # This prefix assertion checks every stopping cut independently of
            # the queue's claimed deadlines, including mid-block stopping cuts.
            eligible = max(0, cut // self.b - 1)
            assert set(range(eligible)) <= self.closed
            self.eligible_checks += eligible
        if cut == self.retire:
            assert self.bulk_next == self.bulk_limit and not self.live
            # Independent oracle check; the scheduled transition below is O(1).
            assert self.closed == set(range(len(self.closed)))
            self.garbage_next = len(self.closed)
            self.garbage_left = self.secret if self.garbage_next < self.capacity else 0
        if cut >= self.retire and self.garbage_next < self.capacity:
            work += 1
            self.garbage_left -= 1
            if self.garbage_left == 0:
                self.disposed.add(self.garbage_next)
                self.garbage_next += 1
                self.garbage_left = self.secret if self.garbage_next < self.capacity else 0
        if cut >= 4 * self.s:
            assert self.garbage_next == self.capacity
            assert len(self.closed | self.disposed) == self.capacity
        self.used_work += work
        return work


def check_calendars():
    families = cuts = eligible = peak = total_work = 0
    # Deliberately abstract small costs; these are not PSF operation counts.
    for setup, pre, data, secret in product((1, 3), repeat=4):
        block = 1 << (32 * max(setup, pre, data, secret) - 1).bit_length()
        states = [Calendar(block << j, block, setup, pre, data, secret)
                  for j in range(4)]
        for cut in range(1, 4 * states[-1].s + 1):
            work = sum(state.step(cut) for state in states if cut > state.s)
            assert work <= 8  # Includes overlapping old/new generation workers.
            peak = max(peak, work)
            live_states = [x for x in states if x.activation <= cut < x.retire]
            assert len(live_states) <= 1
            if states[0].activation <= cut < states[-1].retire:
                assert len(live_states) == 1
            # Per-role allocated secret upper bound, even granting that all
            # future secrets exist from the first preparation tick.
            secret_words = sum(x.capacity * secret for x in states
                               if x.s < cut < 4 * x.s)
            assert secret_words <= cut
            cuts += 1
        for state in states:
            assert state.used_work <= state.s
            assert state.sealed and state.garbage_next == state.capacity
            eligible += state.eligible_checks
            total_work += state.used_work
        families += 1
    # Geometric public-package sums and selection at very large integer scales.
    large = 0
    for exponent in (32, 64, 128, 256, 512):
        for block_exp in (0, 3, 9):
            block = 1 << block_exp
            capacities = [4 * (1 << e) // block for e in range(block_exp, exponent)]
            assert sum(capacities) < 8 * (1 << (exponent - 1)) // block
            scale = 1 << exponent
            for cut in (3 * scale // 2, 2 * scale, 3 * scale - 1):
                assert scale <= cut < 4 * scale
                assert ((cut // block - 1) - 1) < 4 * scale // block
                large += 1
    return dict(cost_families=families, stopping_cuts=cuts,
                eligible_period_checks=eligible, max_combined_worker_service=peak,
                abstract_work=total_work, large_integer_boundary_checks=large)


def main():
    print(json.dumps(dict(calendar=check_calendars(), quorum_cases=check_quorums(),
                          certificates=check_certificates(),
                          complete_log=False, performance_experiment=False), indent=2))


if __name__ == "__main__":
    main()
