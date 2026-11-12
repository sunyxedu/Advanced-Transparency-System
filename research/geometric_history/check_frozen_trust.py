"""Check old-root versus auxiliary-authority dependencies after key exposure.

Run: python3 -m research.geometric_history.check_frozen_trust
Requires cryptography's Ed25519 implementation (no dependency is installed here).

These are finite component counterexamples OUTSIDE the existing lifetime-honest
quorum model. Deterministic, public fixture keys are intentionally exposed. This
is not a PQ implementation, unexposed-key attack, full raw protocol, source
consistency verifier, forward-secure signature scheme, or benchmark.
"""

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .check_publication_anchors import (
    Occurrence, build_sequence, build_snapshot, digest, map_root, must_reject,
    open_sequence, prove_boundary, verify_boundary, verify_opening,
)


CONTEXT = "frozen-checkpoint-exposure-fixture-v1"
QUORUM = 3


def message(domain, *fields):
    return json.dumps([CONTEXT, domain, fields], separators=(",", ":")).encode()


def fixture_keys():
    # Public deterministic seeds: these keys must NEVER protect real data.
    private = {role: Ed25519PrivateKey.from_private_bytes(
        sha256(f"public-exposure-fixture-role-{role}".encode()).digest())
        for role in range(4)}
    return private, {role: key.public_key() for role, key in private.items()}


def vote_message(role, statement):
    return message("role-vote", role, statement.hex())


def sign(private, statement):
    return tuple((role, private[role].sign(vote_message(role, statement)))
                 for role in range(QUORUM))


def expose(private):
    leaked = {}
    for role in range(QUORUM):
        secret = private[role].private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())
        leaked[role] = Ed25519PrivateKey.from_private_bytes(secret)
    return leaked


def verify_quorum(public, statement, certificate):
    roles = [role for role, _ in certificate]
    if len(roles) != QUORUM or roles != sorted(set(roles)):
        raise ValueError("need a sorted distinct quorum")
    for role, signature in certificate:
        if role not in public:
            raise ValueError("unknown role")
        try:
            public[role].verify(signature, vote_message(role, statement))
        except InvalidSignature as error:
            raise ValueError("invalid vote") from error


def fingerprint(width, output_bits, multiplier, value):
    if not (0 < output_bits <= width and 0 <= value < 1 << width
            and 0 < multiplier < 1 << width and multiplier % 2):
        raise ValueError("invalid multiply-shift input")
    return ((multiplier * value) % (1 << width)) >> (width - output_bits)


def collider(width, output_bits, multiplier, value):
    fingerprint(width, output_bits, multiplier, value)
    if output_bits == width:
        raise ValueError("full-width permutation has no collider")
    modulus = 1 << width
    changed_low_bit = (multiplier * value % modulus) ^ 1
    return pow(multiplier, -1, modulus) * changed_low_bit % modulus


def check_colliders():
    pairs = fibres = 0
    for width in range(2, 9):
        modulus = 1 << width
        for multiplier in range(1, modulus, 2):
            for output_bits in range(1, width):
                counts = Counter()
                for value in range(modulus):
                    other = collider(width, output_bits, multiplier, value)
                    actual = fingerprint(width, output_bits, multiplier, value)
                    assert other != value
                    assert fingerprint(width, output_bits, multiplier, other) == actual
                    counts[actual] += 1
                    pairs += 1
                assert len(counts) == 1 << output_bits
                assert set(counts.values()) == {1 << (width - output_bits)}
                fibres += len(counts)
    large = 0
    for width in (64, 128, 256, 512):
        modulus = 1 << width
        for multiplier in (1, modulus - 1, (1 << (width - 1)) + 179):
            for bits in (1, width // 2, width - 1):
                for value in (0, 1, 7, modulus // 2, modulus - 1):
                    other = collider(width, bits, multiplier, value)
                    assert other != value
                    assert fingerprint(width, bits, multiplier, other) == fingerprint(
                        width, bits, multiplier, value)
                    large += 1
    # Noninjectivity is an explicit premise. An exact-slot profile has none.
    for value in range(256):
        must_reject(collider, 8, 8, 179, value)
    return dict(exhaustive_pairs=pairs, checked_fibres=fibres,
                large_integer_pairs=large, exact_width_rejected=256)


@dataclass(frozen=True)
class Lane:
    width: int
    output_bits: int
    multiplier: int
    lower: int
    upper: int
    source_root: str
    buffer_root: str
    fingerprints: tuple[int, ...]
    run_ends: tuple[bool, ...]

    def root(self):
        return digest(CONTEXT, "lane", self.width, self.output_bits, self.multiplier,
                      self.lower, self.upper, self.source_root, self.buffer_root,
                      self.fingerprints, self.run_ends)

    def matching_count(self, query):
        if len(self.fingerprints) != len(self.run_ends):
            raise ValueError("invalid lane vector")
        target = fingerprint(self.width, self.output_bits, self.multiplier, query)
        return sum(end for value, end in zip(self.fingerprints, self.run_ends)
                   if value == target)

    def excludes(self, query, row):
        if not self.lower < row.position < self.upper:
            raise ValueError("row outside lane cut")
        if self.matching_count(query) != 1:
            raise ValueError("not a singleton distinct-slot class")
        if fingerprint(self.width, self.output_bits, self.multiplier, row.key) != fingerprint(
                self.width, self.output_bits, self.multiplier, query):
            raise ValueError("fingerprint mismatch")
        return row.key != query


def block_context(block, size):
    return f"{CONTEXT}:source-block:{block}:{size}"


def block_message(block, size, root):
    return message("source-block-v1", block, size, block * size,
                   (block + 1) * size, root)


def signed_absence(public, pinned_lane_root, lane, cut, query, block, size,
                   root, certificate, opening):
    if lane.root() != pinned_lane_root:
        raise ValueError("different original lane")
    if block < 0 or size < 1 or size & (size - 1) or (block + 2) * size > cut:
        raise ValueError("block not eligible at original cut")
    verify_quorum(public, block_message(block, size, root), certificate)
    row = verify_opening(block_context(block, size), root, size, opening)
    if row.position != block * size + opening.rank:
        raise ValueError("wrong absolute row ordinal")
    return lane.excludes(query, row)


def source_bound_absence(pinned_lane_root, lane, query, opening):
    if lane.root() != pinned_lane_root:
        raise ValueError("different original lane")
    row = verify_opening(CONTEXT + ":source", lane.source_root, lane.upper, opening)
    if row.position != opening.rank:
        raise ValueError("wrong source position")
    return lane.excludes(query, row)


def check_singleton_substitution():
    private, public = fixture_keys()
    cut, lower, upper, position, query = 4096, 2052, 2056, 2053, 7
    width, bits, multiplier, size = 8, 4, 179, 256
    block = position // size
    rows = [Occurrence(p, p % 256, p // 3, p) for p in range(cut)]
    for p in range(lower + 1, upper):
        rows[p] = replace(rows[p], key=query)
    source = build_sequence(CONTEXT + ":source", rows[:upper])
    whole_source = build_sequence(CONTEXT + ":source", rows)
    buffer = build_sequence(CONTEXT + ":buffer", rows[lower + 1:upper])
    fp = fingerprint(width, bits, multiplier, query)
    lane = Lane(width, bits, multiplier, lower, upper, source.root, buffer.root,
                (fp, fp, fp), (False, False, True))
    pinned_root = lane.root()
    old_pin = message("checkpoint-v1", cut, whole_source.root, pinned_root)
    verify_quorum(public, old_pin, sign(private, old_pin))
    pin_hash = sha256(old_pin).hexdigest()

    interval = rows[block * size:(block + 1) * size]
    honest_tree = build_sequence(block_context(block, size), interval)
    honest_cert = sign(private, block_message(block, size, honest_tree.root))
    honest_open = open_sequence(honest_tree, position % size)
    assert not signed_absence(public, pinned_root, lane, cut, query, block, size,
                              honest_tree.root, honest_cert, honest_open)

    other = collider(width, bits, multiplier, query)
    forged_row = replace(rows[position], key=other)
    forged_interval = list(interval)
    forged_interval[position % size] = forged_row
    forged_tree = build_sequence(block_context(block, size), forged_interval)
    forged_statement = block_message(block, size, forged_tree.root)
    assert forged_tree.root != honest_tree.root
    must_reject(verify_quorum, public, forged_statement, honest_cert)

    leaked = expose(private)
    forged_cert = sign(leaked, forged_statement)
    forged_open = open_sequence(forged_tree, position % size)
    assert signed_absence(public, pinned_root, lane, cut, query, block, size,
                          forged_tree.root, forged_cert, forged_open)
    # Truth is computed independently from the actual immutable source rows.
    actual_slots = {row.key for row in rows[lower + 1:upper]}
    assert actual_slots == {query} and lane.matching_count(query) == 1
    original_path = open_sequence(source, position)
    assert not source_bound_absence(pinned_root, lane, query, original_path)
    must_reject(source_bound_absence, pinned_root, lane, query,
                replace(original_path, row=forged_row))
    assert lane.root() == pinned_root and sha256(old_pin).hexdigest() == pin_hash
    return dict(original_cut=cut, row=position, genuine_slot=query, substituted_slot=other,
                block=block, ready=(block + 2) * size,
                original_pin_unchanged=True, old_signature_on_new_root_rejected=True,
                exposed_key_certificate_verifies=True, false_lane_absence_accepted=True,
                original_source_path_rejects=True,
                full_raw_protocol_attack=False, outside_lifetime_fault_model=True)


def check_later_index_substitution():
    private, public = fixture_keys()
    old_cut, anchor, query = 16, 31, 7
    rows = [Occurrence(p, p % 5, p, p) for p in range(anchor)]
    for p in (3, 9, 14, 20):
        rows[p] = replace(rows[p], key=query)
    old_source = build_sequence(CONTEXT + ":source", rows[:old_cut])
    later_source = build_sequence(CONTEXT + ":source", rows)
    old_index = build_snapshot(CONTEXT, rows[:old_cut])
    old_root = map_root(CONTEXT, old_index)
    old_pin = message("checkpoint-v1", old_cut, old_source.root, old_root)
    verify_quorum(public, old_pin, sign(private, old_pin))
    pin_hash = sha256(old_pin).hexdigest()

    good_index = build_snapshot(CONTEXT, rows)
    good_proof = prove_boundary(good_index, query, old_cut)
    assert verify_boundary(CONTEXT, map_root(CONTEXT, good_index), anchor,
                           query, old_cut, good_proof) == 14

    omitted = 14
    false_index = build_snapshot(CONTEXT, [row for row in rows if row.position != omitted])
    false_root = map_root(CONTEXT, false_index)
    statement = message("checkpoint-v1", anchor, later_source.root, false_root)
    certificate = sign(expose(private), statement)
    verify_quorum(public, statement, certificate)
    assert old_cut <= anchor < 2 * old_cut
    # Source prefixes are literally identical; a genuine consistency proof can
    # therefore accompany this false semantic attestation. No consistency-proof
    # algorithm or compact bridge implementation is being tested here.
    assert build_sequence(CONTEXT + ":source", rows[:old_cut]).root == old_source.root
    proof = prove_boundary(false_index, query, old_cut)
    result = verify_boundary(CONTEXT, false_root, anchor, query, old_cut, proof)
    truth = max(row.position for row in rows[:old_cut] if row.key == query)
    assert result == 9 and truth == 14
    must_reject(verify_boundary, CONTEXT, old_root, old_cut, query, old_cut, proof)
    original_proof = prove_boundary(old_index, query, old_cut)
    assert verify_boundary(CONTEXT, old_root, old_cut, query, old_cut, original_proof) == truth
    assert sha256(old_pin).hexdigest() == pin_hash
    return dict(old_cut=old_cut, certified_anchor=anchor, true_latest=truth,
                accepted_false_latest=result, original_pin_unchanged=True,
                genuine_source_prefix_unchanged=True, original_index_rejects=True,
                source_consistency_verifier_implemented=False,
                outside_lifetime_fault_model=True)


def check_certificate_rejections():
    private, public = fixture_keys()
    statement = message("negative-certificate-fixture", 1)
    cert = sign(private, statement)
    verify_quorum(public, statement, cert)
    must_reject(verify_quorum, public, statement, cert[:2])
    must_reject(verify_quorum, public, statement, (cert[0], cert[0], cert[2]))
    must_reject(verify_quorum, public, statement, (cert[0], cert[1], (99, cert[2][1])))
    must_reject(verify_quorum, public, statement, tuple(reversed(cert)))
    role, signature = cert[-1]
    changed = signature[:-1] + bytes([signature[-1] ^ 1])
    must_reject(verify_quorum, public, statement, cert[:-1] + ((role, changed),))
    must_reject(verify_quorum, public, message("wrong-domain", 1), cert)
    return dict(negative_certificate_cases=6, roles=4, quorum=QUORUM)


def main():
    print(json.dumps(dict(
        scope="Post-exposure component checks; no claim against lifetime-honest security",
        colliders=check_colliders(), certificates=check_certificate_rejections(),
        singleton=check_singleton_substitution(), later_index=check_later_index_substitution(),
        production_or_pq_implementation=False, performance_experiment=False,
    ), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
