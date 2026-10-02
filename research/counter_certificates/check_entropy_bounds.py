"""Exact finite checks of frequency-sensitive component bounds and count codecs.

Elias-Fano/gamma are established encodings. This checks mathematical identities,
not an authenticated implementation, a full complexity theorem or performance.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
from itertools import product
import json
from math import prod
from pathlib import Path


def ceil_log_ratio(total, count):
    return ((total - 1) // count).bit_length()


def ef_size(total, entries):
    low = max(0, (total // entries).bit_length() - 1)
    return low, entries * (1 + low) + (total >> low)


def check_codecs(counts):
    total = sum(counts)
    entries = len(counts) + 1
    prefixes = [0]
    for count in counts:
        prefixes.append(prefixes[-1] + count)
    low, size = ef_size(total, entries)
    high = [0] * ((total >> low) + entries)
    lows = []
    for index, value in enumerate(prefixes):
        high[(value >> low) + index] = 1
        lows.extend((value >> bit) & 1 for bit in range(low))
    selected = [index for index, bit in enumerate(high) if bit]
    decoded = []
    for index, position in enumerate(selected):
        tail = sum(lows[index * low + bit] << bit for bit in range(low))
        decoded.append(((position - index) << low) + tail)
    assert decoded == prefixes
    assert len(high) + len(lows) == size <= total + entries
    assert size < entries * (low + 3)

    data, markers = [], []
    for count in counts:
        value = count + 1
        zeros = value.bit_length() - 1
        code = [0] * zeros + [(value >> bit) & 1 for bit in range(zeros, -1, -1)]
        data.extend(code)
        markers.extend([1] + [0] * (len(code) - 1))
    data.append(0)
    markers.append(1)
    selected = [index for index, bit in enumerate(markers) if bit]
    recovered = []
    for begin, end in zip(selected, selected[1:]):
        code = data[begin:end]
        zeros = code.index(1)
        assert len(code) == 2 * zeros + 1
        value = 0
        for bit in code[zeros:]:
            value = (value << 1) | bit
        recovered.append(value - 1)
    assert recovered == list(counts)
    expected = len(counts) + 2 * sum((count + 1).bit_length() - 1 for count in counts)
    assert len(data) == len(markers) == expected + 1 <= 2 * total + entries
    assert len(selected) == entries and selected[0] == 0 and selected[-1] == len(data) - 1
    return len(data), size


def partitions(length):
    """All equality patterns, independent of the spelling of their keys."""
    def visit(prefix, largest):
        if len(prefix) == length:
            yield tuple(prefix)
        else:
            for value in range(largest + 2):
                prefix.append(value)
                yield from visit(prefix, max(largest, value))
                prefix.pop()
    yield from visit([], -1)


def source_case(sequence, statistics):
    length = len(sequence)
    if not length:
        return {"events": 0, "distinct": 0}
    frequencies = Counter(sequence)
    distinct = len(frequencies)
    ceilings = {key: ceil_log_ratio(length, frequency) for key, frequency in frequencies.items()}
    entropy_budget = sum(frequencies[key] * ceilings[key] for key in frequencies)
    levels = (distinct - 1).bit_length()
    total_distinct = total_joins = weighted_joins = 0
    local_product = 1
    ef_bits = dict.fromkeys([2, 3, 4, 8, 16], 0)
    gamma_bits = defaultdict(int)
    height = 1
    while 1 << height <= length:
        width = 1 << height
        for start in range(0, length - width + 1, width):
            left = Counter(sequence[start:start + width // 2])
            right = Counter(sequence[start + width // 2:start + width])
            counts = left + right
            keys = sorted(counts)
            joins = len(left.keys() & right.keys())
            total_distinct += len(counts)
            total_joins += joins
            weighted_joins += height * joins
            local_product *= prod(value + 1 for value in counts.values())
            for density in ef_bits:
                buckets = 1 << (density * len(counts) - 1).bit_length()
                assert density * len(counts) <= buckets < 2 * density * len(counts)
                ef_bits[density] += ef_size(width, buckets + 1)[1]
                # Three arbitrary collision partitions. No random-family or
                # collision-probability assertion is made by this coding check.
                for mode in range(3):
                    grouped = defaultdict(list)
                    for index, key in enumerate(keys):
                        grouped[0 if mode == 0 else index if mode == 1 else index // 2].append(counts[key])
                    for values in grouped.values():
                        assert 1 + sum(values) <= prod(1 + value for value in values)
                    bits = buckets + 2 * sum((sum(values) + 1).bit_length() - 1 for values in grouped.values()) + 1
                    assert bits <= 2 * width + buckets + 1
                    gamma_bits[density, mode] += bits
                    statistics["interval_bucket_partitions"] += 1
            statistics["closed_intervals"] += 1
        height += 1
    assert total_distinct <= entropy_budget + length
    assert total_distinct < length * (levels + 1)
    assert total_joins <= length - distinct
    assert weighted_joins <= sum(ceilings[key] * (frequency - 1) for key, frequency in frequencies.items()) + 2 * length
    assert weighted_joins <= levels * (length - distinct) + 2 * length
    # Product comparison checks sum log2(local_frequency+1) without floats.
    assert local_product <= 1 << (entropy_budget + 3 * length)
    for density, bits in ef_bits.items():
        assert bits <= (2 * density + 1) * length * (3 * levels + 6)
    for (density, mode), bits in gamma_bits.items():
        assert bits <= (2 * density + 2) * entropy_budget + (2 * density + 7) * length
    return {"events": length, "distinct": distinct, "rounded_entropy_budget": entropy_budget,
            "interval_distinct_sum": total_distinct, "group_joins": total_joins,
            "height_weighted_joins": weighted_joins,
            "density_four_ef_data_bits": ef_bits[4],
            "density_four_gamma_data_and_sentinel_bits": {str(mode): gamma_bits[4, mode] for mode in range(3)}}


def packing_prefixes(limit):
    totals = {(density, minimum): [0, 0] for density in [2, 3, 4, 8, 16] for minimum in [1, 32, 256]}
    for end in range(1, limit + 1):
        for height in range(1, (end & -end).bit_length()):
            size = 1 << height
            for (density, minimum), state in totals.items():
                block = max(minimum, end.bit_length())
                buckets = 1 << (density * size - 1).bit_length()
                unary = (size + buckets + block) // block
                gamma = (2 * size + buckets + block) // block
                assert gamma <= 2 * unary
                state[0] += unary
                state[1] += gamma
        for (density, _), (unary, gamma) in totals.items():
            assert unary < (4 * density + 4) * end
            assert gamma < (8 * density + 8) * end
    return {f"density={density},minimum_block_bits={minimum}": {"unary_blocks": state[0], "gamma_blocks_upper_bound": state[1]}
            for (density, minimum), state in totals.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    statistics = defaultdict(int)
    for length in range(7):
        for counts in product(range(5), repeat=length):
            check_codecs(counts)
            statistics["exhaustive_count_arrays"] += 1
    for exponent in range(257):
        value = (1 << exponent) - 1
        for counts in [(value,), (0, value, 0), (value, value + 1), (1, value, 2, 0, value + 3)]:
            check_codecs(counts)
            statistics["wide_integer_count_arrays"] += 1
    for length in range(10):
        for sequence in partitions(length):
            source_case(sequence, statistics)
            statistics["exhaustive_equality_patterns"] += 1
    samples = []
    for length in [65, 257, 4099]:
        for pattern in ["fresh", "one-key", "two-keys", "seven-keys", "marker-fresh", "rare-keys"]:
            sequence = [i if pattern == "fresh" else 0 if pattern == "one-key" else i % 2 if pattern == "two-keys"
                        else i % 7 if pattern == "seven-keys" else (0 if i % 2 == 0 else 1 + i // 2) if pattern == "marker-fresh"
                        else (0 if i % 16 else 1 + i // 16) for i in range(length)]
            samples.append({"pattern": pattern, **source_case(sequence, statistics)})
    packing = packing_prefixes(65536)
    assert statistics["exhaustive_count_arrays"] == 19531
    assert statistics["wide_integer_count_arrays"] == 1028
    assert statistics["exhaustive_equality_patterns"] == 26443
    evidence = {"kind": "finite-exact-frequency-sensitive-count-coding-screen", "passed": True,
                "counts": dict(statistics), "packing_prefixes_checked": 65536,
                "definitions": {"L": "mapped-event length", "f_k": "global key frequency",
                    "A": "sum f_k * ceil(log2(L/f_k))", "D": "number of distinct keys",
                    "H0": "sum (f_k/L) * log2(L/f_k); A <= L*(H0+1)"},
                "component_bounds_checked": {"interval_distinct_sum": "<= A+L",
                    "height_weighted_births": "<= sum ceil(log2(L/f_k))*(f_k-1)+2L",
                    "ef_data_bits": "<= (2*alpha+1)*L*(3*ceil(log2 D)+6)",
                    "gamma_data_and_sentinel_bits": "<= (2*alpha+2)*A+(2*alpha+7)*L",
                    "paired_gamma_block_count": "< (8*alpha+8)*L at endpoint-bound widths"},
                "coding": "established Elias-Fano prefix sums and Elias gamma of count+1; paired markers separately add the same number of bits; scalar syntax round trips only",
                "bucket_modes": {"0": "all keys collide", "1": "all distinct keys separated", "2": "adjacent key pairs collide"},
                "fixtures": samples, "final_packing_totals": packing,
                "not_validated": ["unbounded theorem by finite checks", "authenticated gamma or EF implementation",
                    "succinct address directories or complete retained space", "entropy-sensitive full scheduler/update time",
                    "new collision probability", "allocator capacity", "wall-clock performance", "security", "novelty"],
                "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "counts": dict(statistics), "packing_prefixes_checked": 65536}))


if __name__ == "__main__":
    main()
