# Deriving one inclusion path without rebuilding the endpoint tree

Research screen, 2026-09-18. The compact experiment found that canonical
proofs spend O(log n) metadata work even for the latest item. This screen
derives a single binary-MMB or binary-nested path from public length n and
position i. It supplies an arithmetic algorithm and exact shape tests, not
a new hash primitive, native speed result, or demonstrated SOTA improvement.
Prefix consistency and compact historical hash reconstruction are separate
problems and are not solved here.

## Public arithmetic

Use the [published binary MMB](https://arxiv.org/abs/2511.13582) heights
`h_j=j+bit_j(n+1)`, where peaks are
indexed from the right and `0<=j<t=floor(log2(n+1))`. Put `x=n+1`.
The number of source leaves in the rightmost k mountains is

```
T(k) = 2^k-1 + (x mod 2^k).
```

This follows by summing `2^(j+bit_j(x)) = 2^j + bit_j(x)*2^j`.
For recency `r=n-i`, let `k=floor(log2(r+1))`. The queried mountain has
right index `k-1` if `T(k)>=r`, and k otherwise. Thus locating it needs
one tail comparison, with no scan over the endpoint's full height.

A bit at position j marks a range boundary between mountains j+1 and j.
The published two split rules give the mask

```
Q = (x >> 1) & ~(x & (x >> 2)) & (2^(t-1)-1).
```

Indeed a split occurs exactly when `bit_(j+1)=1` and either `bit_j=0`
(a gap of two) or `bit_(j+2)=0` (an equal pair ending at j+1).
The leading one bit handles the top boundary without adding a fake pair.
Population count gives the number of ranges. Masking and finding the
nearest set bits give the queried range's two endpoint mountain indices.

For original MMB, the required path is then explicit: traverse the ranges
to its right, the prefix before its range, the mountains to its right
within the range, the prefix within that range, and the perfect mountain.
All opaque sibling intervals are obtained with T. Reversing that list
gives the leaf-to-root verification order. There are O(log(r+1)) outputs
and arithmetic operations in the word model described below.

For the nested candidate, apply the same procedure to the local range's
mountain inputs and to the outer range inputs. Input widths do not affect
these binary-MMB topologies. Map local input boundaries to source offsets
using T; no tree has to be built for those input prefixes. The fixed
flat-prefix threshold uses a constant-size forward-fold path instead.

## The one far-boundary exception

Mapping outer input boundaries requires selecting set bits in Q. Most
boundaries are near the tip: the queried opaque mountain and everything
to its right span fewer than three times the queried input's recency.
Likewise, every range strictly to the right lies after that input.
There is one exception: the left edge of the queried input's own range
can be arbitrarily far away. That one boundary may appear twice in the
path, but its selected position is reused.

The initial assumption that *all* relevant outer boundaries were near the
tip failed at `n=7,859,730,850`, recency one, unmodified inner MMBs. The
outer MMB has twelve inputs and its path uses intervals `[10,11)`, `[8,10)`
and `[0,8)`. The boundary at input eight needs the fourth source-range cut,
exceeding the proposed three-cut bound. Enlarging that constant is not a
general repair: for `R=3*2^k` and

```
n = 2*(2^(2R)-1)/3 - 1,
```

the source has exactly R ranges, and the latest-item path needs the
`2^k`-th range cut. Scanning to it would grow with log n.

The implemented repair enumerates only the first `3*range_rank` boundaries
and performs at most one additional bit selection. Selection is implemented
by binary partition and population counts, not treated as a free primitive.
For a W-bit word it takes O(log W) steps; for a 64-bit word, at most six.

Hence the nested algorithm uses O(log(r+1)+log log(n+2)) word operations
and O(log(r+1)) temporary entries. The extra term is absent when no far
selection is needed. A machine model with a unit-cost select instruction
would remove it, but that stronger assumption is not used by this screen.
The word model does assume bit shifts, population count and bit scans on
a word holding n. Arbitrarily long Python integers do not make these
operations constant bit cost. Reading an unbounded public length itself
costs its encoded bit length.

## Validation and scope

```
python3 research/local_inclusion_shapes/model.py
```

Three tests pass. They compare every position through length 257 with the
independently reconstructed trees for binary MMB and both nested thresholds.
They also check 834 large endpoint/recency/profile combinations through
1,025-bit lengths, and retain the far-boundary family through 1,536 bits.
Every sibling's interval and handedness must match the earlier full-tree
model exactly; checking only proof length would not suffice. The large
profiles and operation counters are in `results.json`. Finite test bounds
are not substituted for the asymptotic argument above.

A verifier can use these public sizes and directions with the existing
digest-only proof and the unchanged sized hash equations. This removes
endpoint-wide metadata construction for inclusion; it does not furnish
missing sibling digests to a compact prover. No benchmark, signature
scheme, source-to-key projection, or prefix-consistency speedup follows
from the shape diagnostic alone. The general-log research goal remains open.

The subsequent [native checkpoint](native/README.md) checks the same
arithmetic against real SHA-384 proofs and independent u64 path fixtures.
The [45-run paired comparison](MEASUREMENTS.md) finds faster canonical
verification than full-endpoint reconstruction, with a small remaining
overhead against explicit-size verification. It does not establish a
faster historical prover or overall SOTA dominance.
