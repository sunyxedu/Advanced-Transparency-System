# Delayed-radix native measurements, 2026-09-18

The ternary nested candidate improves several measured costs, but does not
dominate the preserved MMB comparator. Proof bandwidth and some small-update
verification costs regress. This is not a demonstrated SOTA replacement.

Raw data: [75 complete runs](measurements-2026-09-18.json), SHA-256
`eecd06e2604ccdee8f233eca5c2c46c091f702eb2e19119fb88ddf284715e616`.

Measured source commit: `9b92c4032d593ad63a8a24f0d1d16be5662a0db3` (clean worktree at start).
CPU: Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz, pinned to CPU 0.
All profiles use SHA-384, eight-byte arbitrary-position source records,
a root after every append, and all historical roots/nodes retained.
Source record retention, signatures and transport are excluded symmetrically.
The processes ran sequentially in a shuffled order. CPU affinity does not
establish exclusive access to the host. Compiler, source and executable
fingerprints, individual timings and allocated capacities are in the raw data.

Every number below is the median of three runs. Each query mode uses 256
positions/pairs and eight verification repetitions per run; seeds match
between implementations. These are descriptive measurements, not confidence
intervals or worst-case timings. Uniform historical queries choose the
checkpoint uniformly first and then a valid position uniformly within it.

## Append and retained history

Payload charges all node digests, size fields, fixed child slots, and every
checkpoint root identifier. It excludes unused Vec capacity; that separate
allocated-byte counter is preserved in every raw row. Ternary nodes are
88 bytes versus 80 for the binary candidate; this penalty is included.

| Length | Implementation | Append us | Payload MiB | Largest observed internal hashes/append |
| ---: | --- | ---: | ---: | ---: |
| 65,536 | mmb | 3.724 | 22.98 | 5 |
| 65,536 | binary_flat | 3.487 | 22.98 | 5 |
| 65,536 | binary_nested | 3.731 | 23.20 | 11 |
| 65,536 | ternary_flat | 2.848 | 20.24 | 5 |
| 65,536 | ternary_nested | 3.049 | 21.43 | 10 |
| 531,441 | mmb | 3.662 | 186.48 | 5 |
| 531,441 | binary_flat | 3.720 | 186.48 | 5 |
| 531,441 | binary_nested | 3.996 | 195.75 | 16 |
| 531,441 | ternary_flat | 2.876 | 165.87 | 5 |
| 531,441 | ternary_nested | 2.994 | 175.78 | 11 |
| 1,000,003 | mmb | 3.498 | 350.92 | 5 |
| 1,000,003 | binary_flat | 3.667 | 350.92 | 5 |
| 1,000,003 | binary_nested | 4.113 | 376.70 | 16 |
| 1,000,003 | ternary_flat | 2.856 | 313.04 | 5 |
| 1,000,003 | ternary_nested | 3.234 | 331.68 | 11 |
| 1,048,576 | mmb | 3.614 | 367.97 | 5 |
| 1,048,576 | binary_flat | 3.585 | 367.97 | 5 |
| 1,048,576 | binary_nested | 4.056 | 394.67 | 16 |
| 1,048,576 | ternary_flat | 2.922 | 328.20 | 5 |
| 1,048,576 | ternary_nested | 3.036 | 347.78 | 11 |
| 1,594,323 | mmb | 3.791 | 559.50 | 5 |
| 1,594,323 | binary_flat | 3.716 | 559.50 | 5 |
| 1,594,323 | binary_nested | 3.858 | 607.49 | 17 |
| 1,594,323 | ternary_flat | 2.848 | 499.33 | 5 |
| 1,594,323 | ternary_nested | 2.992 | 529.22 | 11 |

The candidate lowers mean append time while its observed per-append hash
maximum is larger. Neither averages nor these observed maxima establish
a better worst-case constant. Record hashing is additional in every profile.

## Current uniform inclusion

| Length | Implementation | Proof bytes | Generate us | Verify us |
| ---: | --- | ---: | ---: | ---: |
| 65,536 | mmb | 1638.7 | 0.905 | 24.032 |
| 65,536 | binary_flat | 1638.7 | 1.760 | 22.888 |
| 65,536 | binary_nested | 1151.6 | 1.540 | 18.518 |
| 65,536 | ternary_flat | 1244.8 | 1.016 | 11.137 |
| 65,536 | ternary_nested | 1221.6 | 1.020 | 10.797 |
| 531,441 | mmb | 1559.9 | 2.261 | 23.269 |
| 531,441 | binary_flat | 1559.9 | 3.382 | 23.341 |
| 531,441 | binary_nested | 1559.9 | 3.457 | 23.537 |
| 531,441 | ternary_flat | 2387.3 | 2.945 | 25.499 |
| 531,441 | ternary_nested | 1471.6 | 2.320 | 12.922 |
| 1,000,003 | mmb | 1426.3 | 2.634 | 19.752 |
| 1,000,003 | binary_flat | 1426.3 | 3.795 | 20.915 |
| 1,000,003 | binary_nested | 1426.3 | 3.912 | 20.759 |
| 1,000,003 | ternary_flat | 1885.0 | 3.215 | 17.524 |
| 1,000,003 | ternary_nested | 1686.6 | 2.812 | 16.833 |
| 1,048,576 | mmb | 2085.6 | 3.109 | 30.344 |
| 1,048,576 | binary_flat | 2085.6 | 5.093 | 30.754 |
| 1,048,576 | binary_nested | 1316.1 | 4.132 | 19.775 |
| 1,048,576 | ternary_flat | 1811.6 | 3.033 | 17.644 |
| 1,048,576 | ternary_nested | 1811.6 | 2.997 | 16.969 |
| 1,594,323 | mmb | 1546.3 | 3.252 | 23.095 |
| 1,594,323 | binary_flat | 1546.3 | 4.403 | 23.191 |
| 1,594,323 | binary_nested | 1546.3 | 4.238 | 22.203 |
| 1,594,323 | ternary_flat | 2626.3 | 4.156 | 28.881 |
| 1,594,323 | ternary_nested | 1649.5 | 3.017 | 14.536 |

## Historical and tip queries

| Length | Implementation | Historical proof bytes | Historical verify us | Latest proof bytes | d=1 proof bytes | d=1 verify us |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 65,536 | mmb | 1081.2 | 15.940 | 122 | 239.7 | 4.624 |
| 65,536 | binary_nested | 1074.5 | 16.859 | 179 | 268.0 | 4.694 |
| 65,536 | ternary_nested | 1195.5 | 11.479 | 122 | 286.7 | 4.581 |
| 531,441 | mmb | 1311.9 | 19.080 | 65 | 242.8 | 4.582 |
| 531,441 | binary_nested | 1285.2 | 19.666 | 65 | 291.4 | 5.225 |
| 531,441 | ternary_nested | 1440.4 | 12.691 | 235 | 302.4 | 5.050 |
| 1,000,003 | mmb | 1405.4 | 19.526 | 122 | 241.0 | 4.250 |
| 1,000,003 | binary_nested | 1347.5 | 19.687 | 122 | 295.6 | 5.282 |
| 1,000,003 | ternary_nested | 1526.5 | 14.392 | 122 | 293.5 | 4.658 |
| 1,048,576 | mmb | 1399.6 | 20.401 | 122 | 242.3 | 4.481 |
| 1,048,576 | binary_nested | 1345.5 | 19.220 | 236 | 296.6 | 5.166 |
| 1,048,576 | ternary_nested | 1535.2 | 13.615 | 122 | 289.3 | 4.400 |
| 1,594,323 | mmb | 1437.7 | 21.567 | 122 | 241.7 | 4.618 |
| 1,594,323 | binary_nested | 1368.0 | 19.133 | 122 | 298.4 | 5.127 |
| 1,594,323 | ternary_nested | 1560.2 | 13.562 | 178 | 292.3 | 4.515 |

First-record, fixed-recency-256, and increments 16, 1,024 and half the
source length are also present in every raw row. No measured mode was
discarded from the retained evidence.

## Interpretation and limits

The ternary nested profile has smaller retained payload and faster mean
append and sampled historical verification at every tested length. Its
historical proof bytes are larger at every tested length. At length
1,000,003 its current uniform proof is about 1,687 bytes versus MMB's
1,426; at length 531,441 its latest proof is 235 bytes versus 65.
Single-append consistency also has larger proofs and mixed timing results.

The binary-flat control produces the same trees and proof sizes as MMB,
with a different manager and verifier implementation. Its timing spread
shows why reductions in hash count alone are not sufficient evidence.
All historical query semantics were retained; this is not a hot-key or
restricted-position experiment.

The comparison covers a materialized MMB history. The published compact
mountain archive uses far fewer stored hashes and reconstructs bagging
nodes for queries; it is not interchangeable with this comparator.
Storage advantages over that representation have not been established.
The logical proof formats include sizes and structural fields and do not
represent a deployed network serializer. The older comparator retains
its smaller one-bit closing programs; the candidate pays for bytecodes.

The general-log SOTA goal remains open. A useful next step must address
these bandwidth/storage comparisons or establish a stronger construction;
selecting only the power-of-two endpoint would not justify a paper claim.
