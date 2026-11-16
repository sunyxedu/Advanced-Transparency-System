#!/usr/bin/env python3
"""Exact geometric sums for a stronger ordinary FIFO upper-budget comparator.

All costs are symbolic. No log of size 2**height is allocated, and no minimum
of an upper-budget expression is called an execution lower bound.
"""

import argparse
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path

from buffer_budget_frontier import Profile, optimize, point


def levels(value, base):
    depth, power = 0, 1
    while power < value:
        depth, power = depth+1, power*base
    return depth


def buffer_levels(base, pack, threshold):
    return 1+levels(Fraction(threshold, pack), base)


def image(slots, base, pack, threshold, width):
    """Count the explicit per-level envelope, keeping each ceiling separately."""
    assert slots >= 1 and base >= 2 and pack >= 1 and threshold >= base*pack and width >= 1
    span, total = base, Fraction(slots*width)
    while span < base*slots:
        intervals = (slots+span-1)//span
        total += intervals*(base*width+Fraction(min(threshold, pack*span)*width, pack))
        if span >= slots:
            break
        span *= base
    # A singleton is a leaf, without an internal directory or FIFO.
    return Fraction(width) if slots == 1 else total


def envelope(slots, base, pack, threshold, width):
    j = buffer_levels(base, pack, threshold)
    fringe = levels(slots, base)*(base*width+Fraction(threshold*width, pack))
    return slots*width*(j+4)+fringe


def finite(counts):
    for base, pack, width, multiplier, extra in product((2, 4, 8, 16), (1, 3, 8),
                                                        (1, 4, 9), (1, 2, 7), (0, 1)):
        threshold = base*pack*multiplier+extra
        for slots in (1, 2, base-1, base, base+1, 37, 129, 1001):
            assert image(slots, base, pack, threshold, width) <= envelope(
                slots, base, pack, threshold, width)
            counts['finite_image_geometric_sums'] += 1
    for final in range(1, 258):
        for step in (1, 3, 7):
            publications = list(range(1, final+1, step))
            anchors = {}
            for r in publications:
                anchors[r.bit_length()-1] = r
            assert sum(anchors.values()) < 4*final
            for r in publications:
                assert r <= anchors[r.bit_length()-1] < 2*r
            for sparse in (False, True):
                d = (lambda r: r.bit_length()) if sparse else (lambda r: r)
                B, p, b, t = 4, 3, 97, 5
                # The current unpublished image and Et checkpoint words are
                # included even if the current cut is already an anchor.
                actual = sum(image(d(r), B, p, b, t) for r in anchors.values())
                actual += image(d(final), B, p, b, t)+len(publications)*t
                bound = (5*final*t*(buffer_levels(B, p, b)+4)+
                         (final.bit_length()+1)*levels(d(final), B)*(B*t+Fraction(b*t, p))+
                         len(publications)*t)
                assert actual <= bound
                counts['anchor_and_unpublished_current_sums'] += 1


def symbolic(counts):
    rows = []
    for log_h in (8, 12, 16, 24, 32, 64, 128, 256):
        H = 1 << log_h
        slow = 1 << (((log_h-1).bit_length()-1).bit_length())
        for t in (1, 4, slow):
            rho = Fraction(1, t*t*log_h)
            profile = Profile(H, t, log_h, H**3*t, rho)
            optimized, _ = optimize(profile)
            B, p = 1 << optimized.digit_bits, t
            b = max(optimized.threshold, B*p)
            admitted = point(profile, optimized.digit_bits, b)
            assert admitted.total_normalized_words <= 2*optimized.total_normalized_words
            L, j = admitted.levels, buffer_levels(B, p, b)
            # Three normalized O(L) allowances stand for packed arrivals,
            # directories and receives. Their implementation constants are
            # not calibrated by this arithmetic; query envelopes shrink.
            clamped = profile.common+3*L+rho*admitted.query_variable
            assert clamped <= 3*admitted.total_normalized_words
            assert j <= 3
            # The retained fringe is polynomial in H. Check its logarithmic
            # magnitude against R=2**H without constructing R itself.
            fringe = (H+1)*L*(B*t+b)
            assert fringe.bit_length() <= H//2
            metadata_per_row = rho*t
            assert metadata_per_row <= t
            # Actual certificate integrity state from the finite schedule is
            # charged separately; its startup is also polynomial here.
            signer_startup_words = t*t*H*H
            assert signer_startup_words.bit_length() <= H//2
            counts['symbolic_admitted_cold_profiles'] += 1
            rows.append(dict(log_height=log_h, height=H, digest_words=t, degree=B,
                pack=p, threshold=b, bounded_buffer_levels=j,
                original_normalized_work=optimized.total_normalized_words,
                admitted_normalized_work=admitted.total_normalized_words,
                conservative_clamped_work=clamped,
                archive_linear_word_coefficient=5*t*(j+4),
                checkpoint_words_per_assignment=metadata_per_row,
                retained_fringe_words=fringe, signer_startup_words=signer_startup_words))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert __debug__, 'Run without -O.'
    counts = Counter()
    finite(counts)
    profiles = symbolic(counts)
    result = dict(passed=True, counts=dict(counts), symbolic_profiles=profiles,
                  checkpoint_metadata_words='E*t', ordinary_semantic_archive_linear=True,
                  earlier_direct_archive_space_separation_not_established=True,
                  execution_lower_bound=False, claims_complete_sota=False,
                  timing_run=False, uniform_security_instantiated=False)
    args.output.write_text(json.dumps(result, default=str, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts)), sort_keys=True))


if __name__ == '__main__':
    main()
