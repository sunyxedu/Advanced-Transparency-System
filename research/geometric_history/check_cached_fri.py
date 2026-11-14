"""Full polynomial/tree references and genuine regenerated-source FRI checks.

These are exact schedule/transcript tests, not security estimates or timings.
Materialized reference arrays live only in this independent test oracle.
"""

import json
from dataclasses import replace
from random import Random

from .binary_field import BinaryField
from .cached_fri import CachedFRI, Proof, points
from .check_cycle_sources import dense_product, machine_blocks, templates
from .check_recomputed_lde import rejected
from .check_recomputed_lincheck import evaluate, interpolate, polynomial_fold
from .check_streamed_merkle import materialized
from .cycle_index import CycleIndex
from .cycle_sources import CycleLincheckStreams, CycleSources
from .recomputed_lde import AdditiveBasis


def reference(engine, coefficients):
    """Monomial division, then complete independent trees at every depth."""
    field, state = engine.field, engine.profile
    roots, all_paths, challenges = [], [], []
    vectors, shift = engine.domains[0].vectors, engine.domains[0].shift
    for depth in range(engine.folds):
        locations = []
        for i in range(1 << len(vectors)):
            x = shift
            for bit, v in enumerate(vectors):
                if i >> bit & 1:
                    x ^= v
            locations.append(x)
        values = tuple(evaluate(field, coefficients, x) for x in locations)
        root, paths = materialized(engine.layer_context(depth), values, engine.width)
        roots.append(root)
        all_paths.append(paths)
        state, challenge = engine.challenge(state, root)
        challenges.append(challenge)
        coefficients = polynomial_fold(field, coefficients, vectors[0], challenge)
        e = vectors[0]
        vectors = tuple(field.mul(v, v ^ e) for v in vectors[1:])
        shift = field.mul(shift, shift ^ e)
    assert len(coefficients) == 1
    final = coefficients[0]
    queries = engine.queries_after(state, final)
    selected = []
    for depth, paths in enumerate(all_paths):
        wanted = set()
        for query in queries:
            start = (query >> depth) & ~1
            wanted.update((start, start + 1))
        selected.append(tuple(paths[i] for i in sorted(wanted)))
    return Proof(tuple(roots), final, tuple(selected)), tuple(challenges), queries


def run_one(field, vectors, shift, folds, coefficients, cache_log, queries, counts):
    engine = CachedFRI(field, vectors, shift, folds, cache_log, queries, b'suffix-cache test')
    source_calls = 0

    def source():
        nonlocal source_calls
        source_calls += 1
        # Source is computed again each time; no hidden evaluation array.
        for x in points(vectors, shift):
            yield evaluate(field, coefficients, x)

    actual = engine.prove(source)
    expected, challenges, locations = reference(engine, coefficients)
    assert actual == expected
    assert engine.transcript(actual.roots, actual.final) == (challenges, locations)
    assert engine.verify(actual, expected.roots[0])
    stats, cut = engine.stats, engine.cut
    assert source_calls == stats['initial_passes'] == cut + 1 + int(cut > 0)
    assert stats['initial_values'] == source_calls * (1 << len(vectors))
    assert stats['cached_values'] == sum(1 << (len(vectors) - j) for j in range(cut, folds + 1))
    assert stats['cached_values'] < 2 * engine.cache
    assert stats['simultaneous_early_observers'] == (min(cut + 1, folds) if cut else 0)
    expected_paths = sum(len(paths) * (len(vectors) - j) for j, paths in enumerate(actual.openings))
    assert stats['path_digests'] == expected_paths
    counts['profiles'] += 1
    counts['initial_passes'] += source_calls
    counts['initial_values'] += stats['initial_values']
    counts['authenticated_paths'] += sum(map(len, actual.openings))
    counts['path_digests'] += expected_paths
    counts['duplicate_query_profiles'] += int(len(set(locations)) < len(locations))
    counts['largest_cut'] = max(counts['largest_cut'], cut)
    return engine, actual, source


def main():
    field, rng = BinaryField(), Random(202611146)
    counts = dict(profiles=0, initial_passes=0, initial_values=0, authenticated_paths=0,
                  path_digests=0, duplicate_query_profiles=0, largest_cut=0,
                  malformed_rejections=0, tamper_rejections=0, reset_rejections=0,
                  degree_rejections=0, native_profiles=0, native_source_blocks=0,
                  native_lde_resets=0, native_lde_values=0)
    for ell in range(1, 8):
        for variant in range(3):
            canonical = tuple(1 << j for j in range(ell))
            vectors = (canonical if variant == 0 else tuple(reversed(canonical)) if variant == 1
                       else tuple((1 << j) ^ ((1 << j) - 1) for j in range(ell)))
            shift = 0 if variant == 0 else 4096 ^ (17 * ell)
            terminal_log = min(ell - 1, variant)
            folds = ell - terminal_log
            coefficients = tuple(rng.randrange(field.size) for _ in range(1 << folds))
            # Independent check of binary point enumeration, including affine shifts.
            basis = AdditiveBasis(field, vectors)
            assert tuple(points(vectors, shift)) == tuple(basis.point(i, shift) for i in range(1 << ell))
            previous = None
            for cache_log in range(terminal_log, ell + 1):
                engine, proof, source = run_one(field, vectors, shift, folds, coefficients,
                                                cache_log, 5, counts)
                if previous is not None:
                    assert proof == previous
                previous = proof
    # Proof framing, public profile binding, and content substitutions.
    first = proof.openings[0][0]
    bad_paths = [replace(first, value=first.value ^ 1),
                 replace(first, index=first.index ^ 1),
                 replace(first, siblings=(b'x' * 32,) + first.siblings[1:])]
    mutations = [replace(proof, final=proof.final ^ 1),
                 replace(proof, roots=(b'x' * 32,) + proof.roots[1:]),
                 replace(proof, roots=proof.roots[:-1]),
                 replace(proof, openings=proof.openings + ((),)),
                 replace(proof, openings=(proof.openings[0][:-1],) + proof.openings[1:])]
    mutations += [replace(proof, openings=((p,) + proof.openings[0][1:],) + proof.openings[1:])
                  for p in bad_paths]
    for mutation in mutations:
        counts['tamper_rejections'] += rejected(lambda: engine.verify(mutation, proof.roots[0]))
    counts['tamper_rejections'] += rejected(lambda: engine.verify(proof, b'x' * 32))
    other = CachedFRI(field, vectors, shift, folds, ell, 5, b'wrong context')
    counts['tamper_rejections'] += rejected(lambda: other.verify(proof, proof.roots[0]))
    # Exact source framing and changed resets. Every offending invocation is counted.
    vectors, shift, folds = (1, 2, 4, 8), 4096, 2
    fixture = tuple(9 for _ in range(16))
    engine = CachedFRI(field, vectors, shift, folds, 2, 3, b'reset audit')
    for bad in (fixture[:-1], fixture + (9,), (True,) + fixture[1:], (field.size,) + fixture[1:]):
        counts['malformed_rejections'] += rejected(lambda: engine.prove(lambda: iter(bad)))
    calls = 0

    def changed():
        nonlocal calls
        calls += 1
        return iter(tuple(9 ^ (calls & 1) for _ in range(16)))

    counts['reset_rejections'] += rejected(lambda: engine.prove(changed))
    assert calls == 4
    # Degree 4 stays nonconstant after two folds on a four-point terminal domain.
    bad_coefficients = (0, 0, 0, 0, 1)
    counts['degree_rejections'] += rejected(lambda: engine.prove(
        lambda: (evaluate(field, bad_coefficients, x) for x in points(vectors, shift))))
    for cache_log in (1, 5, True):
        counts['malformed_rejections'] += rejected(lambda: CachedFRI(field, vectors, shift, folds,
                                                                   cache_log, 3, b'bad cache'))
    counts['malformed_rejections'] += rejected(lambda: CachedFRI(field, (1, 1), 0, 1, 1, 3, b'bad basis'))

    # Real resettable lincheck source: no full wire/evaluation tape in its producer.
    cycles, inputs, initial = 2, (9, 26), 13
    expected = initial
    for value in inputs:
        expected = field.mul(expected, expected) ^ value
    factory = lambda: machine_blocks(field, inputs, initial, expected)
    full = tuple(value for block in factory() for value in block)  # Reference only.
    basis = AdditiveBasis(field, tuple(1 << i for i in range(15)))
    for slots in templates():
        index = CycleIndex(field, cycles, slots)
        size, k = index.size, index.size.bit_length() - 1
        matrix = tuple(index.entries())
        mz = dense_product(field, matrix, full)
        alpha, beta, shift = 32768, 32769, 4096
        sa = 1
        for row in range(size):
            sa = field.mul(sa, alpha ^ row)
        transpose = [0] * size
        for row, column, coefficient in matrix:
            transpose[column] ^= field.mul(field.mul(sa, field.inv(alpha ^ row)), coefficient)
        native = tuple(field.mul(field.mul(sa, field.inv(alpha ^ i)), mz[i])
                       ^ field.mul(transpose[i], full[i]) for i in range(size))
        coefficients = interpolate(field, tuple(range(size)), native)
        for cache_log in (3, k + 1):
            real_source = CycleSources(index, factory)
            lincheck = CycleLincheckStreams(basis, real_source, k + 1, min(k, cache_log),
                                            shift, alpha, beta)
            lde_stats = {}
            engine = CachedFRI(field, basis.vectors[:k + 1], shift, k, cache_log, 3,
                               b'regenerated lincheck')
            actual = engine.prove(lambda: lincheck.oracle('g1', lde_stats))
            reference_proof, _, _ = reference(engine, coefficients)
            assert actual == reference_proof
            assert engine.verify(actual, reference_proof.roots[0])
            assert lincheck.stats['matrix_passes'] == 0
            assert lde_stats['passes'] == engine.stats['initial_passes'] * ((2 * size) >> min(k, cache_log))
            assert real_source.stats['passes'] == 2 * lde_stats['passes']
            assert real_source.stats['peak_adapter_blocks'] == 2
            counts['native_profiles'] += 1
            counts['native_source_blocks'] += real_source.stats['blocks']
            counts['native_lde_resets'] += lde_stats['passes']
            counts['native_lde_values'] += lde_stats['source_values']
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
