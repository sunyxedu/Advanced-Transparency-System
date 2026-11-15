"""Exact checks for projected checkpoint digests and a proposed blind-map lemma.

The accepted bad packet is for an intentionally insufficient replacement
interface, not ATS certification or QUASI's common-input security game.
Known public fixture signing secrets are insecure. No timing or PQ claim.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, product
import json
from math import comb
from pathlib import Path

import check_coded_quorum as coded
import check_selective_raw as raw


def checkpoint_suite():
    config = {name: sha256(('hash-restriction/' + name).encode()).hexdigest()
              for name in ('mapper_id', 'source_id', 'source_format', 'roster_id')}
    config.update(auditors=94, faults=31, quorum=63)
    return raw.Suite(config, dict(version='net-belt-raw-v1', word_bits=32,
                                  budget_bits=256, count_limit=(1 << 28) - 1))


def one_record(suite, blob):
    replay = raw.Replay(suite, lambda _: [b'fixed-key'])
    replay.append(blob)
    checkpoint = replay.expected(0)
    assert replay.accepts(checkpoint)
    return replay, checkpoint


def public_projection_attack():
    suite = checkpoint_suite()
    first, base = one_record(suite, b'target-raw')
    second, other = one_record(suite, b'other-raw')
    assert base.row_root != other.row_root
    # All counts and index metadata remain well formed; the row/source relation is false.
    target = replace(base, row_root=other.row_root)
    assert not first.accepts(target) and not second.accepts(target)
    target_digest = target.identity(suite.p)
    context = b'public-projection-replacement/' + bytes.fromhex(suite.ctx)
    maps, keys, public = coded.fixture(94, 32, context)
    assert all(len(row) == 1 for row in maps)
    chosen, packet, replayers, identities = [], [], [], set()
    for role in range(32):
        wanted = coded.selected(target_digest, maps[role])
        for nonce in range(100000):
            blob = b'valid-raw/' + role.to_bytes(4, 'big') + nonce.to_bytes(4, 'big')
            replay, cp = one_record(suite, blob)
            identity = cp.identity(suite.p)
            if coded.selected(identity, maps[role]) == wanted:
                break
        else:
            raise AssertionError('finite fixture search exhausted')
        assert identity != target_digest and identity not in identities
        identities.add(identity)
        assert not replay.accepts(target)
        signature = keys[role].sign(coded.selected(identity, maps[role]))
        assert coded.verify_word(context, role, public[role], wanted, signature)
        packet.append((role, signature))
        replayers.append(replay)
        chosen.append(dict(role=role, candidates=nonce + 1, raw=blob.hex(),
                           full_checkpoint_digest=identity.hex(),
                           selected_byte=wanted.hex()))
    # Roles 63..93 are the designated corrupt roles. Never re-sign an honest key.
    for role in range(63, 94):
        packet.append((role, keys[role].corrupt_sign(coded.selected(target_digest, maps[role]))))
    assert len(packet) == 63
    assert coded.verify(context, 32, maps, public, target_digest, packet)
    changed = bytes((target_digest[0] ^ 1,)) + target_digest[1:]
    assert not coded.verify(context, 32, maps, public, changed, packet)
    assert not coded.verify(context + b'/wrong', 32, maps, public, target_digest, packet)
    assert all(not replay.accepts(target) for replay in replayers)
    assert all(keys[i].used == (i < 32) for i in range(94))
    return dict(n=94, f=31, q=63, m=32, d=1, signed_honest_roles=32,
                corrupt_roles=list(range(63, 94)),
                target_digest=target_digest.hex(), raw_root=target.raw_root.hex(),
                row_root=target.row_root.hex(), index_root=target.index_root.hex(),
                target_raw=b'target-raw'.hex(), substituted_row_raw=b'other-raw'.hex(),
                total_candidates=sum(item['candidates'] for item in chosen),
                selected=chosen, full_digest_collisions=0,
                honest_short_word_forgeries=0, honest_key_reuses=0,
                target_rejected_by_every_used_own_raw_replayer=True,
                replacement_packet_accepts=True,
                scope='public-projection replacement outside common-input agreement; not an ATS or QUASI break')


def gf16_mul(a, b):
    value = 0
    while b:
        if b & 1:
            value ^= a
        a <<= 1
        if a & 16:
            a ^= 0x13  # X^4+X+1.
        b >>= 1
    return value


def binary_rank(rows):
    basis = {}
    for value in rows:
        while value:
            bit = value.bit_length() - 1
            if bit not in basis:
                basis[bit] = value
                break
            value ^= basis[bit]
    return len(basis)


def fingerprint_rows(a, bits):
    return [sum(((gf16_mul(a, 1 << j) >> bit) & 1) << j for j in range(4))
            for bit in range(bits)]


def exact_kernel_moments():
    assert all(len({gf16_mul(a, x) for x in range(16)}) == 16 for a in range(1, 16))
    out = []
    for bits in (1, 2):
        mask = (1 << bits) - 1
        for delta in range(1, 16):
            assert sum((gf16_mul(a, delta) & mask) == 0 for a in range(16)) == 16 >> bits
        for k in (1, 2, 3):
            rank_sum, kernel_sum, cases = Fraction(), 0, 0
            for seeds in product(range(16), repeat=k):
                rank = binary_rank([row for a in seeds for row in fingerprint_rows(a, bits)])
                kernel = sum(all((gf16_mul(a, x) & mask) == 0 for a in seeds)
                             for x in range(16))
                assert kernel == 1 << (4 - rank)
                rank_sum += Fraction(1, 1 << rank)
                kernel_sum += kernel
                cases += 1
            mean = rank_sum / cases
            expected = Fraction(1, 16) + Fraction(15, 16 * (1 << (k * bits)))
            assert mean == expected == Fraction(kernel_sum, cases * 16)
            out.append(dict(field_bits=4, fingerprint_bits=bits, roles=k,
                            seed_tuples=cases, kernel_vector_checks=cases * 16,
                            exact_mean_inverse_rank=[mean.numerator, mean.denominator]))
    return out


def exact_boundary_forks():
    """Two honest vote groups and one reused equal word can make two quorums.

    This is an algebraic transcript check, not a secret-map signer implementation.
    A matching word can reuse its existing OTS signature without any forgery.
    """
    out = []
    left_digest, right_digest = 3, 11
    delta = left_digest ^ right_digest
    for f in (1, 2):
        n, q, h = 3 * f + 1, 2 * f + 1, f + 1
        left_roles, right_roles = list(range(h)), list(range(h, 2 * f + 1))
        corrupt = list(range(2 * f + 1, n))
        assert len(left_roles + corrupt) == q
        for bits in (1, 2):
            mask, accepted, cases = (1 << bits) - 1, 0, 0
            for seeds in product(range(16), repeat=h):
                matching = [i for i, a in enumerate(seeds)
                            if (gf16_mul(a, delta) & mask) == 0]
                if matching:
                    reused = matching[0]
                    assert (gf16_mul(seeds[reused], left_digest) & mask) == (
                        gf16_mul(seeds[reused], right_digest) & mask)
                    right_quorum = sorted(right_roles + [reused] + corrupt)
                    assert len(set(right_quorum)) == q
                    assert set(left_roles + corrupt) & set(right_quorum) == set(corrupt + [reused])
                    accepted += 1
                cases += 1
            success = Fraction(accepted, cases)
            assert success == 1 - (1 - Fraction(1, 1 << bits)) ** h
            out.append(dict(n=n, f=f, q=q, honest_intersection=1,
                            fingerprint_bits=bits, seed_tuples=cases,
                            two_quorums_accepted=accepted,
                            exact_success_probability=[success.numerator, success.denominator],
                            honest_votes_per_role=1, honest_word_forgeries=0))
    return out


def component_bounds(n, f, q, width, bits, queries):
    h, gap = q - f, 2 * q - n - f
    assert 0 < h <= n and gap > 0 and q <= n - f and 0 < bits <= width
    p = Fraction(1, 1 << bits)
    semantic = queries * comb(n, h) * ((2 * p) ** h + Fraction(1, 1 << width) * (1 + p) ** h)
    fork = queries ** 2 * comb(n, gap) * (2 * p) ** gap
    collision = Fraction(queries * (queries - 1), 2 * (1 << width))
    seed_guess = Fraction(n * queries, 1 << width)
    return dict(semantic=semantic, same_context_fork=fork,
                full_digest_collision=collision, hidden_seed_guess=seed_guess)


def certified_bits(bound):
    assert 0 < bound <= 1
    return (bound.denominator // bound.numerator).bit_length() - 1


def finite_component_ledger():
    out = []
    width, queries, goal = 512, 1 << 64, Fraction(1, 1 << 128)
    for n, f in ((4, 1), (70, 23), (129, 32), (257, 64)):
        q = n - f
        for bits in range(1, width + 1):
            bounds = component_bounds(n, f, q, width, bits, queries)
            total = sum(bounds.values())
            if total <= goal:
                break
        else:
            raise AssertionError('no profile meets the stated component bound')
        word_bytes = (bits + 7) // 8
        chain_count = len(coded.digits(bytes(word_bytes)))
        out.append(dict(n=n, f=f, q=q, honest_threshold=q - f,
                        honest_quorum_intersection=2 * q - n - f,
                        digest_bits=width, message_query_budget=queries,
                        seed_oracle_query_budget=queries, fingerprint_bits=bits,
                        selected='smallest bit width satisfying this component sum',
                        total_component_bound_bits=certified_bits(total),
                        terms={key:certified_bits(value) for key,value in bounds.items()},
                        word_bytes_with_zero_padding=word_bytes,
                        nibble_chains_per_share=chain_count,
                        seed_plus_chain_bytes_per_share=width // 8 + 32 * chain_count,
                        full_same_digest_chains=len(coded.digits(bytes(width // 8))),
                        omitted=['OTS forgery','commitment binding','key authentication',
                                 'other contexts','cold history','quantum queries']))
    return out


def endorsement_intersections():
    """Check the set-counting lemma; no assumption about message hashing here."""
    out = []
    for n, f, q in ((7, 1, 6), (9, 2, 7)):
        gap, h = 2 * q - n - f, q - f
        r = (gap + 1) // 2
        corrupt = set(range(n - f, n))  # Other fixed corrupt sets follow by symmetry.
        safe, relaxed = [], []
        for quorum in combinations(range(n), q):
            honest = sorted(set(quorum) - corrupt)
            for count in range(r + 1):
                for mismatches in combinations(honest, count):
                    endorsers = set(honest) - set(mismatches)
                    relaxed.append(endorsers)
                    if count < r:
                        assert len(endorsers) >= h - r + 1
                        safe.append(endorsers)
        minimum, pairs = n, 0
        for left in safe:
            for right in safe:
                common = len(left & right)
                assert common >= gap - 2 * r + 2 >= 1
                minimum = min(minimum, common)
                pairs += 1
        disjoint = next((sorted(left), sorted(right)) for left in relaxed
                        for right in relaxed if not left & right)
        out.append(dict(n=n, f=f, q=q, h=h, g=gap, mismatch_threshold=r,
                        permitted_mismatches_per_packet=r - 1,
                        quorum_mismatch_configurations=len(safe), checked_pairs=pairs,
                        minimum_actual_honest_intersection=minimum,
                        disjoint_supports_if_r_mismatches_allowed=disjoint,
                        corruption_scope='one fixed corrupt set; relabeling gives the others'))
    return out


def global_endorsement_ledger():
    out = []
    width, queries, contexts = 512, 1 << 64, 1 << 32
    target = Fraction(1, 1 << 128)
    for n, f in ((4, 1), (70, 23), (129, 32), (257, 64)):
        q = n - f
        h, gap = q - f, 2 * q - n - f
        r = (gap + 1) // 2
        assert n * contexts <= queries  # Honest message hashing fits this cap.
        for bits in range(1, width + 1):
            p = Fraction(1, 1 << bits)
            mismatch = contexts * queries * comb(n, r) * (
                (2 * p) ** r + Fraction(1, 1 << width) * (1 + p) ** r)
            collision = Fraction(queries * (queries - 1), 2 * (1 << width))
            seed_guess = Fraction(n * contexts * queries, 1 << width)
            total = mismatch + collision + seed_guess
            if total <= target:
                break
        else:
            raise AssertionError('global component bound not met')
        chains = len(coded.digits(bytes((bits + 7) // 8)))
        out.append(dict(n=n, f=f, q=q, h=h, g=gap, r=r,
                        guaranteed_actual_honest_endorsers=h - r + 1,
                        guaranteed_pairwise_actual_honest_intersection=gap - 2 * r + 2,
                        contexts=contexts, global_message_query_budget=queries,
                        global_seed_query_budget=queries, digest_bits=width,
                        fingerprint_bits=bits, component_bound_bits=certified_bits(total),
                        uniform_r_mismatch_bound_bits=certified_bits(mismatch),
                        seed_plus_chain_bytes_per_share=width // 8 + 32 * chains,
                        extra_previous_certificate_checks_per_role=0,
                        extra_checks_scope='conditional on the direct classical endorsement argument and original lifetime prefix locks',
                        omitted=['OTS forgery','commitment binding','key authentication',
                                 'quantum queries','durability implementation']))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = dict(public_projection=public_projection_attack(),
                  kernel_moments=exact_kernel_moments(),
                  one_third_boundary_forks=exact_boundary_forks(),
                  proposed_classical_component_ledger=finite_component_ledger(),
                  endorsement_intersections=endorsement_intersections(),
                  proposed_global_endorsement_ledger=global_endorsement_ledger(),
                  secure_fixture_keys=False, secret_projection_scheme_implemented=False,
                  theorem_mechanically_proved=False, quantum_security_proved=False,
                  full_log_adapter=False, performance_experiment=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
