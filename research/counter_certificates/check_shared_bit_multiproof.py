#!/usr/bin/env python3
"""Exact common-Merkle-root cost screen for contiguous interval bit tables.

Counts canonical multiproof cuts, not hash values, protocol security or runtime.
No new log profile is implemented and no existing proof encoding is changed.
"""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import itertools
import json
from pathlib import Path
import random

from check_hereditary_plain import ready_range

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compact(start, end):
    """Ordinary maximal dyadic cover, without the delayed-ready rule."""
    result = []
    while start < end:
        size = 1 << ((end - start).bit_length() - 1)
        if start:
            size = min(size, start & -start)
        result.append((start, size))
        start += size
    return result


def lower_charge(start, mass):
    assert mass >= 2 and mass & (mass - 1) == 0
    half = mass // 2
    parts = compact(start, start + half)
    block = max(parts, key=lambda p: p[1])
    a, width = block
    assert a % width == 0 and start <= a < a + width <= start + half
    assert 2 * width >= half
    height = width.bit_length() - 1
    return block, Fraction(width * height, half)


def frontier_upwards(capacity, requested):
    """Sibling set at each height, coalescing all requested ancestors."""
    assert capacity > 0 and capacity & (capacity - 1) == 0
    active = set(requested)
    assert active and min(active) >= 0 and max(active) < capacity
    result = set()
    mass = 1
    while mass < capacity:
        for node in active:
            if (node ^ 1) not in active:
                result.add(((node ^ 1) * mass, mass))
        active = {node // 2 for node in active}
        mass *= 2
    assert active == {0}
    return result


def frontier_recursive(capacity, requested):
    """Independent tree descent over sorted mandatory positions."""
    points = sorted(set(requested))
    assert points and 0 <= points[0] <= points[-1] < capacity
    frontier = set()

    def visit(start, mass, begin, end):
        if begin == end:
            frontier.add((start, mass))
            return
        if mass == 1:
            assert end == begin + 1 and points[begin] == start
            return
        half, mid = mass // 2, begin
        while mid < end and points[mid] < start + half:
            mid += 1
        visit(start, half, begin, mid)
        visit(start + half, half, mid, end)

    visit(0, capacity, 0, len(points))
    return frontier


def check_cut(capacity, points, frontier):
    pieces = sorted([(p, 1) for p in set(points)] + list(frontier))
    cursor = 0
    for start, mass in pieces:
        assert start == cursor and start % mass == 0
        cursor += mass
    assert cursor == capacity


def layout(masses, offset):
    tables, position = [], offset
    for mass in masses:
        block, lower = lower_charge(position, mass)
        tables.append((position, mass, block, lower))
        position += mass
    capacity = 1 << ((max(1, position) - 1).bit_length())
    return tables, capacity


def one_case(tables, capacity, points, independent=True):
    frontier = frontier_upwards(capacity, points)
    if independent:
        assert frontier == frontier_recursive(capacity, points)
    check_cut(capacity, points, frontier)
    charged = 0
    for index, (start, mass, (a, width), _) in enumerate(tables):
        first, second = points[2*index:2*index+2]
        assert start <= first < start + mass // 2 <= second < start + mass
        if a <= first < a + width:
            local = {(p, m) for p, m in frontier if a <= p and p + m <= a + width}
            # Only this table's FIRST mandatory probe can occur inside Q.
            assert len(local) == width.bit_length() - 1
            charged += len(local)
    assert charged <= len(frontier)
    return len(set(points)) + len(frontier)


def exhaustive():
    layout_count = queries = monotonic = 0
    # Both endpoints vary independently in their respective halves.
    for masses in sorted(set(itertools.permutations((2, 4, 8)))):
        for offset in range(9):
            tables, capacity = layout(masses, offset)
            choices = []
            for start, mass, _, _ in tables:
                choices.extend((range(start, start + mass//2), range(start + mass//2, start + mass)))
            total_units, count = 0, 0
            for points in itertools.product(*choices):
                units = one_case(tables, capacity, points)
                total_units += units
                count += 1
                queries += 1
                # Extra owner probes may shrink sibling counts, not total units.
                extra = next((p for p in range(capacity) if p not in points), None)
                if extra is not None:
                    larger = set(points) | {extra}
                    assert len(larger) + len(frontier_upwards(capacity, larger)) >= units
                    monotonic += 1
            bound = sum((table[3] for table in tables), Fraction())
            assert Fraction(total_units, count) >= bound
            layout_count += 1
    # Validate the dyadic-interior lemma beyond power-aligned layouts.
    interiors = 0
    for exponent in range(1, 11):
        mass = 1 << exponent
        for start in range(129):
            block, expected = lower_charge(start, mass)
            # Enumerate contained dyadic blocks independently for small ranges.
            candidates = []
            width = 1
            while width <= mass//2:
                first = ((start + width - 1)//width)*width
                for a in range(first, start + mass//2 - width + 1, width):
                    candidates.append((a, width))
                width *= 2
            assert block[1] == max(w for _, w in candidates)
            assert expected >= Fraction(max(exponent - 2, 0), 2)
            interiors += 1
    return dict(layouts=layout_count, endpoint_choices=queries, extra_probe_checks=monotonic,
                dyadic_interior_checks=interiors)


def scales():
    records = []
    rng = random.Random(0xB17CA7)
    for height in (8, 12, 16, 20, 32, 64, 128):
        count = 1 << height
        cover = ready_range(count//2, count, count)
        got = Counter(p.mass for p in cover)
        expected = Counter({1 << h: 1 for h in range(height - 1)})
        expected[1] += 1
        assert got == expected
        # Actual 256-bit table blocks for all-distinct source intervals.
        masses = [p.mass//32 for p in cover if p.mass >= 64]
        assert sorted(masses) == [1 << k for k in range(1, height - 6)]
        descending = sorted(masses, reverse=True)
        orders = dict(ascending=sorted(masses), descending=descending,
                      alternating=descending[::2]+descending[1::2])
        for order, sequence in orders.items():
            for offset in (0, 1, 13):
                tables, capacity = layout(sequence, offset)
                bound = sum((table[3] for table in tables), Fraction())
                universal = Fraction(sum(max(m.bit_length()-3, 0) for m in masses), 2)
                assert bound >= universal
                units = []
                for repetition in range(8):
                    points = []
                    for start, mass, _, _ in tables:
                        if repetition == 0:
                            points.extend((start, start + mass//2))
                        elif repetition == 1:
                            points.extend((start + mass//2 - 1, start + mass - 1))
                        else:
                            points.extend((start+rng.randrange(mass//2), start+mass//2+rng.randrange(mass//2)))
                    units.append(one_case(tables, capacity, points))
                records.append(dict(source_height=height, table_order=order, prefix_blocks=offset,
                                    table_count=len(tables), table_blocks=sum(masses),
                                    universal_expected_lower=[universal.numerator, universal.denominator],
                                    layout_expected_lower=[bound.numerator, bound.denominator],
                                    sampled_proof_units=units))
    return records


def raw_window(height):
    count = 1 << height
    cut = stage = 0
    next_stage = 1
    while next_stage <= count:
        cut, stage = stage, next_stage
        next_stage = stage + 1 + stage//2
    assert cut * 3 <= count * 2
    cover = ready_range(cut, count, count)
    geometry = {(p.start, p.mass) for p in cover}
    selected = []
    for h in range(6, height - 2):
        mass = 1 << h
        start = count - 2 * mass
        assert start * 4 >= count * 3 and start >= cut
        assert (start, mass) in geometry
        distinct = mass//2 + 1
        part = 1 << ((2*distinct - 1).bit_length())
        assert part == 2 * mass
        assert 2*(2*part)//256 == mass//32
        selected.append(mass//32)
    return cut, stage, next_stage, selected


def raw_marker_checks():
    checkpoints = events = 0
    for height in range(15):
        cut = stage = 0
        next_stage = 1
        seen = set()
        for position in range(1 << height):
            seen.add(None if position % 2 == 0 else position//2)
            count = position + 1
            if count == next_stage:
                cut, stage = stage, count
                next_stage = stage + len(seen)
            events += 1
        expected = raw_window(height)
        assert expected[:3] == (cut, stage, next_stage)
        # Actual distinct sets for the geometrically chosen late intervals.
        for h in range(1, max(1, height - 2)):
            mass = 1 << h
            keys = {None if p % 2 == 0 else p//2 for p in range(count-2*mass, count-mass)}
            assert len(keys) == mass//2 + 1
        checkpoints += 1
    return dict(literal_events=events, original_checkpoints=checkpoints)


def symbolic():
    result = []
    for height in (16, 32, 64, 128, 256, 512, 1024, 4096):
        for beta in (8, max(8, (height-1).bit_length())):
            # Table k=h+3-beta. Charge max(k-2,0)/2, h<=H-2.
            terms = max(0, height - beta - 1)
            lower = Fraction(terms*(terms+1), 4)
            direct = sum((Fraction(max(h + 1 - beta, 0), 2) for h in range(1, height - 1)), Fraction())
            assert lower == direct
            _, _, _, raw_blocks = raw_window(height)
            raw_lower = Fraction(sum(max(b.bit_length()-3, 0) for b in raw_blocks), 2)
            # The raw-row formula above uses native 256-bit blocks.
            raw_terms = max(0, height - 10)
            assert raw_lower == Fraction(raw_terms*(raw_terms+1), 4)
            result.append(dict(source_height=height, block_bits=1 << beta,
                               universal_expected_lower=[lower.numerator, lower.denominator],
                               raw_native_block_selected_tables=len(raw_blocks),
                               raw_native_block_expected_lower=[raw_lower.numerator, raw_lower.denominator]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'shared-bit-multiproof-evidence.json')
    args = parser.parse_args()
    files = [Path(__file__), HERE/'check_hereditary_plain.py']
    fingerprints = {str(p.relative_to(REPO)): digest(p) for p in files}
    evidence = dict(kind='contiguous-shared-bit-merkle-multiproof-cost-screen', passed=False,
                    scope='Exact structural cut counts, not a new authenticated archive, native timing, security experiment or representation-independent lower bound',
                    unit='One requested fixed-width bit block or one opaque digest; block width at least digest width; metadata/source/snapshot/certificate costs excluded and nonnegative',
                    distribution='Analytical uniform first/second endpoint in each table half; independence between tables unnecessary for lower bound; fixed-seed sampled positions are geometry checks, not probability estimates',
                    large_sizes='Arbitrary-precision symbolic source sizes; no allocation proportional to source size, no native 64-bit or concrete security instantiation',
                    sources_sha256=fingerprints)
    try:
        evidence['exhaustive'] = exhaustive()
        evidence['scales'] = scales()
        evidence['raw_marker'] = raw_marker_checks()
        evidence['symbolic'] = symbolic()
        for name, value in fingerprints.items():
            assert digest(REPO/name) == value, name
        evidence['passed'] = True
    except BaseException as error:
        evidence['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(dict(passed=True, exhaustive=evidence['exhaustive'], scale_layouts=len(evidence['scales']),
                          symbolic_cases=len(evidence['symbolic']), evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
