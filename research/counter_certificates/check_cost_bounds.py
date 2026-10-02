"""Exact finite checks of historical packing sums; no timing or memory measurement."""

import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    # Full end bins include leaves here; excluding leaves only reduces the sum.
    for j in range(32):
        weight = sum(Fraction((1 << (j - h)) * (1 << h), j + 1) for h in range(j + 1))
        assert weight == 1 << j
    weight = Fraction(0)
    maximum_weight_ratio = Fraction(0)
    words = 0
    maximum_word_ratio = Fraction(0)
    intervals = 0
    for end in range(1, 65537):
        block_bits = end.bit_length()
        largest_height = (end & -end).bit_length() - 1
        for height in range(largest_height + 1):
            size = 1 << height
            weight += Fraction(size, block_bits)
            if height:
                # r<32m, so m+r+1<=33m+1 is a conservative bound; round each
                # interval separately and retain its actual endpoint width.
                words += (33 * size + 1 + block_bits - 1) // block_bits
                intervals += 1
        assert weight < 2 * end
        assert words <= 68 * end
        assert 2 * words - intervals <= 136 * end
        maximum_weight_ratio = max(maximum_weight_ratio, weight / end)
        maximum_word_ratio = max(maximum_word_ratio, Fraction(words, end))
    evidence = {"kind": "finite-exact-historical-packing-bound-check", "passed": True,
                "complete_end_bins": 32, "all_prefixes_checked": 65536,
                "includes_immutable_original_endpoint_widths": True,
                "max_normalized_packing_weight": str(maximum_weight_ratio),
                "max_normalized_conservative_counter_words": str(maximum_word_ratio),
                "bounds_checked": {"packing_weight": "<2L", "counter_words": "<=68L", "counter_hashes": "<=136L"},
                "not_validated": ["unbounded theorem", "actual allocator usage", "runtime performance", "end-to-end CT source publication cost", "cryptographic security", "novelty"],
                "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "complete_end_bins": 32, "all_prefixes_checked": 65536}))


if __name__ == "__main__":
    main()
