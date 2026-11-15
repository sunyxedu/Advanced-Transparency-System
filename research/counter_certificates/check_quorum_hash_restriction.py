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


def exact_general_gap_forks():
    """Check the attack behind the literal projection/WOTS packet-size floor.

    The field enumeration and constructed quorum sets independently check the
    binomial expression. This is not a real signature or full-log attack.
    """
    out = []
    left_digest, right_digest = 3, 11
    for n, f, q in ((3, 0, 3), (4, 0, 3), (5, 1, 4), (6, 1, 5), (7, 1, 5)):
        h, gap = q - f, 2 * q - n - f
        assert 1 <= gap <= h and q <= n - f
        left_roles = list(range(h))
        right_roles = list(range(h, n - f))
        corrupt = list(range(n - f, n))
        left_quorum = set(left_roles + corrupt)
        assert len(left_quorum) == q
        for bits in (1, 2):
            mask, accepted, specified, cases = (1 << bits) - 1, 0, 0, 0
            for seeds in product(range(16), repeat=h):
                matching = [i for i, a in enumerate(seeds)
                            if (gf16_mul(a, left_digest) & mask) == (
                                gf16_mul(a, right_digest) & mask)]
                fixed_subset_matches = all(i in matching for i in range(gap))
                if len(matching) >= gap:
                    reused = matching[:gap]
                    right_quorum = set(right_roles + reused + corrupt)
                    assert len(right_quorum) == q
                    assert left_quorum & right_quorum == set(reused + corrupt)
                    accepted += 1
                else:
                    assert not fixed_subset_matches
                specified += fixed_subset_matches
                cases += 1
            p = Fraction(1, 1 << bits)
            tail = sum(comb(h, k) * p ** k * (1 - p) ** (h - k)
                       for k in range(gap, h + 1))
            success, fixed = Fraction(accepted, cases), Fraction(specified, cases)
            assert success == tail and fixed == p ** gap and success >= fixed
            out.append(dict(n=n, f=f, q=q, g=gap, h=h, fingerprint_bits=bits,
                            seed_tuples=cases, two_quorums_accepted=accepted,
                            success_probability=[success.numerator, success.denominator],
                            fixed_subset_lower_bound=[fixed.numerator, fixed.denominator],
                            honest_votes_per_role=1, honest_word_forgeries=0))
    assert sum(row['seed_tuples'] for row in out) == 286720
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


def projection_packet_floors(profiles):
    """Necessary format costs, distinct from sufficient security estimates.

    These bit counts grant authenticated one-time keys and omit all their paths.
    No result here establishes a concrete security level for a profile.
    """
    out = []
    security_bits, digit_bits, chain_bits = 128, 4, 256
    for row in profiles:
        n, f, q = row['n'], row['f'], row['q']
        gap, r, bits = row['g'], row['r'], row['fingerprint_bits']
        assert gap == 2 * q - n - f and 1 <= r <= q and gap <= q
        assert gap * bits >= security_bits
        attack_floor = Fraction(1, 1 << (gap * bits))
        # Exact integer form of J Q C(n,r) 2^(-r(b-1)) <= 2^-kappa.
        required = (row['contexts'] * row['global_message_query_budget'] *
                    comb(n, r) * (1 << security_bits))
        required_exponent = (required - 1).bit_length()
        assert (1 << (r * (bits - 1))) >= required
        assert r * (bits - 1) >= required_exponent
        # Literal packet values include padding/checksum; the floor uses only
        # unpadded data digits. Check against the independent WOTS encoder.
        data_chains = q * ((bits + digit_bits - 1) // digit_bits)
        literal_chains = q * len(coded.digits(bytes((bits + 7) // 8)))
        required_packet_floor = Fraction(q * chain_bits * security_bits,
                                        gap * digit_bits)
        proof_method_floor = Fraction(chain_bits * required_exponent, digit_bits)
        assert literal_chains >= data_chains
        assert data_chains * chain_bits >= required_packet_floor
        assert data_chains * chain_bits >= proof_method_floor
        out.append(dict(n=n, f=f, q=q, g=gap, r=r, fingerprint_bits=bits,
                        target_bits_for_necessary_conditions=security_bits,
                        fixed_subset_attack_probability=[attack_floor.numerator,
                                                         attack_floor.denominator],
                        necessary_fingerprint_bits=(security_bits + gap - 1) // gap,
                        minimum_global_bound_exponent=required_exponent,
                        actual_global_bound_exponent=r * (bits - 1),
                        data_chain_values=data_chains, literal_chain_values=literal_chains,
                        literal_chain_bits=literal_chains * chain_bits,
                        revealed_seed_bits=q * row['digest_bits'],
                        attack_based_packet_floor_bits=[required_packet_floor.numerator,
                                                        required_packet_floor.denominator],
                        proof_method_packet_floor_bits=[proof_method_floor.numerator,
                                                        proof_method_floor.denominator],
                        source_signature_and_key_paths_excluded=True))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    global_profiles = global_endorsement_ledger()
    report = dict(public_projection=public_projection_attack(),
                  kernel_moments=exact_kernel_moments(),
                  one_third_boundary_forks=exact_boundary_forks(),
                  general_gap_forks=exact_general_gap_forks(),
                  proposed_classical_component_ledger=finite_component_ledger(),
                  endorsement_intersections=endorsement_intersections(),
                  proposed_global_endorsement_ledger=global_profiles,
                  projection_packet_floors=projection_packet_floors(global_profiles),
                  secure_fixture_keys=False, secret_projection_scheme_implemented=False,
                  theorem_mechanically_proved=False, quantum_security_proved=False,
                  full_log_adapter=False, performance_experiment=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
