#!/usr/bin/env python3
"""Small-buffer/full-inverse radix tradeoff: exact conditional cost screen.

Reuses the checked FIFO semantic oracle with a single block per buffer. Table
layout counts assume the existing accepted-table geometry, not a new security
experiment. No native backend, benchmark or complete wire verifier is supplied.
"""
import argparse
from fractions import Fraction
import hashlib
import itertools
import json
from pathlib import Path
import random

from check_radix_buffer_cost import RadixOracle, add_checks, ceil_div, ceil_log


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def capacities(width, digit_bits):
    assert width >= 2 and 1 <= digit_bits <= width.bit_length()-1
    lower = max(1 << digit_bits, ceil_div(width, ceil_log(width+1)))
    assert lower <= width
    return sorted({lower, width})


def full_layout(model, hash_bits=256, word_bits=64):
    """Allocated bit-field lengths, NOT encoded values or process memory."""
    assert model.block_size == model.capacity
    inverse_width = ceil_log(model.capacity+1)
    visited, pending = set(), list(model.roots)
    result = dict(nonempty_buffers=0, public_table_raw_bits=0, public_table_allocated_bits=0,
                  private_inverse_raw_bits=0, private_inverse_padded_bits=0,
                  table_merkle_hashes=0, max_table_block_path=0)
    while pending:
        node = pending.pop()
        if node is None or id(node) in visited:
            continue
        visited.add(id(node))
        if node.directory is not None:
            pending.extend(node.directory.children)
        if not node.buffer:
            assert node.local is None
            continue
        table = node.local
        assert table is not None and not table.children
        assert (table.begin, table.end) == (0, len(node.buffer))
        distinct = len(table.keys)
        vertices = 2*(1 << ceil_log(2*distinct))
        assert 4*distinct <= vertices < 8*distinct
        bits = 2*vertices
        blocks = ceil_div(bits, hash_bits)
        block_capacity = 1 << ceil_log(blocks)
        inverse = vertices*inverse_width
        result['nonempty_buffers'] += 1
        result['public_table_raw_bits'] += bits
        result['public_table_allocated_bits'] += block_capacity*hash_bits
        result['private_inverse_raw_bits'] += inverse
        result['private_inverse_padded_bits'] += ceil_div(inverse, word_bits)*word_bits
        result['table_merkle_hashes'] += 2*block_capacity-1
        result['max_table_block_path'] = max(result['max_table_block_path'], ceil_log(blocks))
    assert len(visited) == model.versions
    assert model.local_nodes == result['nonempty_buffers']
    assert model.local_rows == model.buffer_rows
    assert result['private_inverse_raw_bits'] <= 8*model.buffer_rows*inverse_width
    assert result['private_inverse_padded_bits'] <= result['private_inverse_raw_bits']+model.versions*word_bits
    assert result['public_table_raw_bits'] <= 16*model.buffer_rows
    assert result['public_table_allocated_bits'] <= 2*(16*model.buffer_rows+model.versions*hash_bits)
    assert result['table_merkle_hashes']*hash_bits <= 4*(16*model.buffer_rows+model.versions*hash_bits)
    result.update(hash_bits=hash_bits, word_bits=word_bits, inverse_field_bits=inverse_width,
                  snapshot_versions=model.versions, child_directory_slots=model.radix*model.flushes)
    return result


def full_query_cost(model, cost):
    assert cost['local_path'] == 0
    assert cost['negative_sets'] <= model.height
    assert cost['positive_rows'] < model.capacity
    assert cost['single_owner_source_selects'] <= model.height**2
    assert cost['block_source_selects'] <= model.capacity*model.height
    # The full vertex inverse replaces the previous cycle-helper stride.
    return dict(negative_sets=cost['negative_sets'], positive_rows=cost['positive_rows'],
                inverse_packed_reads=cost['negative_sets'],
                owner_source_selects=cost['single_owner_source_selects'],
                positive_source_selects=cost['block_source_selects'])


def exhaustive():
    totals = dict(streams=0, appended_events=0, original_checkpoints=0)
    for width, digit_bits, length in ((2, 1, 5), (3, 1, 4), (4, 2, 3)):
        for sequence in itertools.product(range(1 << width), repeat=length):
            for capacity in capacities(width, digit_bits):
                model = RadixOracle(width, digit_bits, capacity, capacity)
                for key in sequence:
                    model.append(key)
                    totals['appended_events'] += 1
                model.check_retained()
                full_layout(model)
                for checkpoint in range(length+1):
                    checked = model.check_snapshot(checkpoint, list(range(1 << width)), True)
                    add_checks(totals, checked)
                    for cost in checked['costs']:
                        full_query_cost(model, cost)
                    totals['original_checkpoints'] += 1
                totals['streams'] += 1
    return totals


def patterns():
    rng = random.Random(0xB10CA2026)
    result = []
    profiles = ((6, 1, 257), (8, 2, 513), (12, 3, 1027), (16, 3, 2051),
                (32, 2, 1027), (32, 4, 1027), (64, 3, 1027))
    for width, digit_bits, count in profiles:
        universe = 1 << width
        data = dict(hot=[0]*count, cycle=[i % universe for i in range(count)],
                    random=[rng.randrange(universe) for _ in range(count)],
                    long_prefix=[rng.randrange(4) for _ in range(count)],
                    marker_interleaved=[0 if i % 2 == 0 else universe//2+(i//2) % (universe//2) for i in range(count)])
        # Match query keys across both capacities, as well as the source sequence.
        query_keys = sorted({0, 1, 2, universe//2, universe-1, *[rng.randrange(universe) for _ in range(7)]})
        for name, sequence in data.items():
            queries = sorted(set(query_keys) | {sequence[i] for i in
                             (0, count//4, count//2, count-2, count-1)})
            for capacity in capacities(width, digit_bits):
                model = RadixOracle(width, digit_bits, capacity, capacity)
                for key in sequence:
                    model.append(key)
                model.check_retained()
                checks, maxima = {}, {}
                for checkpoint in sorted({0, 1, count//4, count//2, count-1, count}):
                    checked = model.check_snapshot(checkpoint, queries)
                    add_checks(checks, checked)
                    for raw_cost in checked['costs']:
                        for key, value in full_query_cost(model, raw_cost).items():
                            maxima[key] = max(maxima.get(key, 0), value)
                counts = model.counts()
                counts['source_model_large_buffer_endpoint'] = counts.pop('endpoint_profile')
                result.append(dict(pattern=name, **counts, inverse_mode='full packed vertex-to-buffer ordinal',
                                   buffer_profile='upper B=kappa' if capacity == width else 'lower max(A,ceil(kappa/ell))',
                                   checked=checks, layout=full_layout(model), max_sampled_query_counts=maxima))
    return result


def pair(value):
    value = Fraction(value)
    return [value.numerator, value.denominator]


def symbolic():
    records = []
    for exponent in (4, 8, 12, 16, 24, 32, 64, 128):
        width = 1 << exponent
        ell = ceil_log(width+1)
        choices = {f'epsilon_1_over_{d}': max(1, exponent//d) for d in (2, 3, 4)}
        choices['log_key_width_radix'] = ceil_log(ell)
        for name, digit_bits in choices.items():
            radix, height = 1 << digit_bits, ceil_div(width, digit_bits)
            for capacity in capacities(width, digit_bits):
                versions = 1+Fraction(radix*height, capacity)
                rows = (capacity-1)*versions
                inverse_width = ceil_log(capacity+1)
                inverse_word_bound = 8*rows*inverse_width/width
                construction = width+capacity+radix*height+Fraction(radix*height, capacity)
                # Substitute log L=lambda=w=kappa, retaining algebraic factors.
                proof = capacity+height*(width+digit_bits+5)
                selections = height*height+capacity*height
                target_space = Fraction(radix*ell, digit_bits)
                assert rows <= capacity+radix*height
                assert versions <= 1+Fraction(2*radix*ell, digit_bits)
                assert inverse_word_bound <= 24*target_space
                assert construction*digit_bits <= 6*radix*width
                assert proof*digit_bits <= 6*width*width
                assert selections*digit_bits <= 4*width*width
                records.append(dict(parameter_family=name, key_bits=width, digit_bits=digit_bits,
                                    radix=radix, height=height, capacity=capacity,
                                    version_budget_per_event=pair(versions), row_budget_per_event=pair(rows),
                                    full_inverse_word_budget_per_event=pair(inverse_word_bound),
                                    construction_unit_expression=pair(construction),
                                    proof_unit_expression=proof, source_select_expression=selections,
                                    target_space_factor=pair(target_space),
                                    normalized_construction=pair(construction*digit_bits/(radix*width)),
                                    normalized_query=pair(Fraction(proof*digit_bits, width*width))))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'small-radix-tradeoff-evidence.json')
    args = parser.parse_args()
    sources = [Path(__file__).resolve(), HERE/'check_radix_buffer_cost.py',
               HERE/'check_buffered_trie_cost.py', HERE/'check_radix_select_phases.py']
    fingerprints = {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    evidence = dict(kind='small-radix-buffer-full-inverse-tradeoff-screen', passed=False,
                    sources_sha256=fingerprints,
                    scope='Parameter/retained-layout and ideal-set latestness screen; not a new cryptographic implementation, native runtime comparison or SOTA result',
                    layout='Counts field reservations conditional on accepted two-choice table geometry; no random graph or inverse array contents are built',
                    query_cost='The ideal-set oracle forces one genuine owner per nonempty negative buffer; these are conservative occupied-slot source-recovery counts, not actual random table-slot outcomes or wire bytes',
                    source_select='Checked Elias--Fano encoding with Python popcount select; constant-time succinct bitvector select is still a primitive premise',
                    storage='Full reference vectors/sets in the oracle are excluded from representation claims; layout components do not include a completed native header/wire encoding or process allocator overhead',
                    symbolic='Arbitrary-precision algebra with comparable widths, not allocation at those sizes or a concrete security parameter selection')
    try:
        evidence['exhaustive'] = exhaustive()
        evidence['patterns'] = patterns()
        evidence['symbolic'] = symbolic()
        for name, value in fingerprints.items():
            assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == value
        evidence['passed'] = True
    except BaseException as error:
        evidence['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(dict(passed=True, exhaustive=evidence['exhaustive'],
                          pattern_cases=len(evidence['patterns']), symbolic_cases=len(evidence['symbolic']),
                          evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
