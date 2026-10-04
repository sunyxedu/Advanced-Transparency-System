#!/usr/bin/env python3
"""Online temporal prefix/suffix cover and all-history cost screen.

Exact table key sets are an oracle, not authenticated openings. This checks
birth readiness, original endpoints, descriptor addressing and cost identities;
it does not implement the manifest protocol, a native archive or a benchmark.
"""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import random


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def ceil_log(number):
    return (max(1, number)-1).bit_length()


def height(radix, count):
    result, child = 0, 1
    while child <= count:
        result += 1
        child *= radix
    return result


def bounds(radix, reference):
    level, start, kind, index = reference
    if level == 0:
        assert kind == 'leaf' and index == 0
        return start, start+1
    child = radix**(level-1)
    assert start % (radix*child) == 0
    if kind == 'P':
        assert 1 <= index <= radix
        return start, start+index*child
    assert kind == 'Q' and 1 <= index < radix
    return start+index*child, start+radix*child


def full(radix, level, start):
    return (level, start, 'P', radix) if level else (0, start, 'leaf', 0)


def cover(radix, count, lower, upper):
    assert 0 <= lower <= upper <= count
    if lower == upper:
        return []
    level, mass = 0, 1
    while mass < count:
        level += 1
        mass *= radix

    def prefix(depth, start, end):
        size = radix**depth
        if end == start+size:
            return [full(radix, depth, start)]
        assert depth > 0 and start < end < start+size
        child = size//radix
        complete, tail = divmod(end-start, child)
        result = [(depth, start, 'P', complete)] if complete else []
        if tail:
            result += prefix(depth-1, start+complete*child, end)
        return result

    def suffix(depth, start, begin):
        if begin == start:
            return [full(radix, depth, start)]
        size = radix**depth
        assert depth > 0 and start < begin < start+size
        child = size//radix
        first, offset = divmod(begin-start, child)
        if offset == 0:
            return [(depth, start, 'Q', first)]
        result = suffix(depth-1, start+first*child, begin)
        if first+1 < radix:
            result.append((depth, start, 'Q', first+1))
        return result

    if lower == 0:
        return prefix(level, 0, upper)
    start = 0
    while True:
        if lower == start and upper == start+mass:
            return [full(radix, level, start)]
        assert level > 0
        child = mass//radix
        left = (lower-start)//child
        right = (upper-1-start)//child
        if left == right:
            start += left*child
            mass, level = child, level-1
            continue
        return (suffix(level-1, start+left*child, lower)
                +[full(radix, level-1, start+i*child) for i in range(left+1, right)]
                +prefix(level-1, start+right*child, upper))


class Archive:
    def __init__(self, radix, sequence):
        assert radix >= 2 and radix & (radix-1) == 0
        self.radix, self.events = radix, []
        self.tables, self.manifests = {}, [()]
        self.mass = self.manifest_nodes = 0
        self.prefix_counts = [(0, 0, 0)]
        for key in sequence:
            self.append(key)

    def append(self, key):
        self.events.append(key)
        end, radix = len(self.events), self.radix
        child, level, born = 1, 1, []
        while child <= end and end % child == 0:
            start = ((end-1)//(radix*child))*(radix*child)
            completed = (end-start)//child
            born.append((level, start, 'P', completed))
            if completed == radix:
                born.extend((level, start, 'Q', i) for i in range(1, radix))
            child *= radix
            level += 1
        for offset, reference in enumerate(born):
            begin, actual_end = bounds(radix, reference)
            assert actual_end == end and reference not in self.tables
            depth, _, kind, index = reference
            assert offset == (depth-1)*radix+(index if kind == 'Q' else 0)
            self.tables[reference] = frozenset(self.events[begin:end])
            self.mass += end-begin
        self.manifests.append(tuple(born))
        self.manifest_nodes += 2*(1 << ceil_log(len(born)))-1
        self.prefix_counts.append((len(self.tables), self.mass, self.manifest_nodes))

    def check_prefix_cost(self, count):
        radix = self.radix
        tables, mass = 0, 0
        child = 1
        levels = height(radix, count)
        while child <= count:
            complete, remainder = divmod(count, radix*child)
            partial = remainder//child
            tables += complete*(2*radix-1)+partial
            rows = child*(complete*radix**2+partial*(partial+1)//2)
            assert rows <= count*radix
            mass += rows
            child *= radix
        actual_tables, actual_mass, manifest_nodes = self.prefix_counts[count]
        assert (tables, mass) == (actual_tables, actual_mass)
        valuation_sum, power = 0, radix
        while power <= count:
            valuation_sum += count//power
            power *= radix
        assert tables == count+radix*valuation_sum
        assert tables*(radix-1) <= count*(2*radix-1)
        assert tables <= 3*count and mass <= count*radix*levels
        assert manifest_nodes <= 4*tables

    def check_cover(self, count, lower, upper):
        references = cover(self.radix, count, lower, upper)
        assert len(references) <= 2*height(self.radix, count)+self.radix
        if lower == 0:
            assert len(references) <= height(self.radix, count)
        cursor, keys = lower, set()
        for reference in references:
            begin, end = bounds(self.radix, reference)
            assert begin == cursor and begin < end <= upper <= count
            cursor = end
            if reference[0] == 0:
                keys.add(self.events[begin])
            else:
                assert reference in self.tables
                level, _, kind, index = reference
                offset = (level-1)*self.radix+(index if kind == 'Q' else 0)
                assert self.manifests[end][offset] == reference
                keys.update(self.tables[reference])
        assert cursor == upper and keys == set(self.events[lower:upper])
        return keys, len(references)


def exact(cases):
    rng = random.Random(0x71AE2026)
    rows = []
    for radix in (2, 4, 8, 16, 32):
        sequence = [rng.randrange(17) for _ in range(129)]
        archive = Archive(radix, sequence)
        max_pieces = 0
        for count in range(len(sequence)+1):
            archive.check_prefix_cost(count)
            cases['prefix_cost_identities'] += 1
            for lower in range(count+1):
                # All subranges at every old checkpoint through 48; all
                # suffixes plus selected internal ranges at larger counts.
                ends = range(lower, count+1) if count <= 48 else sorted({lower, (lower+count)//2, count})
                for upper in ends:
                    _, pieces = archive.check_cover(count, lower, upper)
                    max_pieces = max(max_pieces, pieces)
                    cases['old_checkpoint_ranges'] += 1
            for key in range(18):
                latest = max((p for p in range(count) if sequence[p] == key), default=-1)
                candidates = {-1, latest, 0, count-1}
                candidates.update(p for p in range(count) if sequence[p] == key)
                for claimed in candidates:
                    accepted = False
                    if -1 <= claimed < count and (claimed == -1 or sequence[claimed] == key):
                        keys, _ = archive.check_cover(count, claimed+1, count)
                        accepted = key not in keys
                    assert accepted == (claimed == latest)
                    cases['ideal_latest_claims'] += 1
                    cases['rejected_wrong_latest_claims'] += int(not accepted)
            if count in (0, 1, 3, 17, 48, 64, 127, 128, 129):
                prefix = Archive(radix, sequence[:count])
                assert prefix.manifests == archive.manifests[:count+1]
                assert all(archive.tables[ref] == keys for ref, keys in prefix.tables.items())
                cases['independent_prefix_replays'] += 1
        rows.append(dict(radix=radix, events=len(sequence), table_instances=len(archive.tables),
                         summed_mass=archive.mass, manifest_hash_nodes=archive.manifest_nodes,
                         max_manifest_entries=max(map(len, archive.manifests)), max_checked_cover_pieces=max_pieces))
    return rows


def large_shapes(cases):
    """Arithmetic-only coverage beyond the materialized source fixtures."""
    rng = random.Random(0xB017D)
    largest = 0
    profiles = 0
    for radix in (2, 4, 8, 16, 32, 64):
        for exponent in (1, 2, 3, 4, 8, 16):
            for delta in (-1, 0, 1):
                count = radix**exponent+delta
                largest = max(largest, count)
                profiles += 1
                ranges = [(0, count), (0, 1), (count-1, count), (count//2, count)]
                for _ in range(48):
                    lower = rng.randrange(count+1)
                    ranges.append((lower, rng.randrange(lower, count+1)))
                for lower, upper in ranges:
                    references = cover(radix, count, lower, upper)
                    assert len(references) <= 2*height(radix, count)+radix
                    if lower == 0:
                        assert len(references) <= height(radix, count)
                    cursor = lower
                    for ref in references:
                        begin, end = bounds(radix, ref)
                        assert begin == cursor and begin < end <= upper <= count
                        cursor = end
                        level, _, kind, index = ref
                        if level == 0:
                            continue
                        reduced, valuation = end, 0
                        while reduced % radix == 0:
                            reduced //= radix
                            valuation += 1
                        assert level <= valuation+1
                        if kind == 'Q':
                            assert level <= valuation
                        else:
                            assert index == (radix if level <= valuation else reduced % radix)
                        offset = (level-1)*radix+(index if kind == 'Q' else 0)
                        assert offset < radix*valuation+1
                    assert cursor == upper
                    cases['arithmetic_only_large_ranges'] += 1
    return dict(profiles=profiles, largest_source_count=largest,
                scope='Integer endpoint/birth/cover checks only; no source allocation or native address-width claim at these counts')


def symbolic():
    result = []
    for exponent in (4, 8, 12, 16, 24, 32, 64, 128):
        # t=kappa=log2(L) is represented directly; 2**t is NOT allocated.
        t = 1 << exponent
        for denominator in (2, 3, 4):
            a = max(1, exponent//denominator)
            radix = 1 << a
            height_bound = 1+(t+a-1)//a
            assert a*radix <= t
            w = t+a+4  # Includes additional archive addressing bits.
            width_sum = 2*t+w
            space = Fraction(4*width_sum+radix*height_bound, t)
            body = 2*t+radix*height_bound+3
            query = (2*height_bound+radix)*(t+a+ceil_log(height_bound)+5)+t
            assert space <= 20*Fraction(radix, a)
            assert body <= 5*Fraction(t*radix, a)
            assert query <= 20*Fraction(t*t, a)
            result.append(dict(exponent=exponent, epsilon_denominator=denominator,
                               comparable_log_source_length=t, digit_bits=a, radix=radix,
                               height_upper=height_bound, addressing_word_bits=w,
                               space_unit_expression=[space.numerator, space.denominator],
                               construction_unit_expression=body, query_unit_expression=query))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'temporal-prefix-suffix-evidence.json')
    args = parser.parse_args()
    source = Path(__file__).resolve()
    fingerprint = hashlib.sha256(source.read_bytes()).hexdigest()
    result = dict(kind='temporal-prefix-suffix-birth-and-cost-screen', passed=False,
                  sources_sha256={str(source.relative_to(REPO)): fingerprint},
                  scope='Exact interval birth, source-endpoint manifest offsets, disjoint range coverage and retained row/header identities',
                  limits='Ideal exact key sets and full source vectors; no detached manifest cryptography, secure seeding, compressed inverse implementation, native byte allocation, timing or SOTA claim',
                  symbolic_scope='Rounded cost expressions with comparable widths; not concrete security parameters or native encoded bytes')
    cases = Counter()
    try:
        result['radices'] = exact(cases)
        result['large_shapes'] = large_shapes(cases)
        result['symbolic'] = symbolic()
        assert hashlib.sha256(source.read_bytes()).hexdigest() == fingerprint
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        result['cases'] = dict(sorted(cases.items()))
        args.evidence.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(passed=True, cases=result['cases'], radices=result['radices'],
                          symbolic_cases=len(result['symbolic']), evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
