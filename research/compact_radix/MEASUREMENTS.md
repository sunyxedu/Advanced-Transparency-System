# Compact archive measurements, 2026-09-18

The stronger compact comparison confirms a storage/CPU/bandwidth tradeoff.
Ternary profiles retain about 25% fewer mountain digests than binary ones,
but canonical historical proofs remain larger. Canonical encoding saves
structural bytes by increasing verifier work. No SOTA dominance is established.

Raw evidence: [all 75 runs](measurements-2026-09-18.json), SHA-256
`bd0082c88ef8088fcf7e72eb624702068405f0bd69599ad2d4d6074e1c7afdee`.

Measured commit: `0b50153423eae4041f96044852472a4678d34a7a`; worktree clean at start.
Host: Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz; one pinned CPU, sequential shuffled runs.
Settings match the preceding materialized comparison: SHA-384, eight-byte
records, three repetitions, 256 queries per mode and eight verification
repetitions. Reported values are medians of runs, not confidence intervals.
The raw metadata preserves source/compiler/executable fingerprints.

## Storage and root access

All entries except `mmb` use mountain-only storage. The `mmb` row is the
preserved materialized reference, included to expose the reconstruction
cost rather than to serve as the only storage comparator. Digest payload
excludes records, signatures, allocator bookkeeping and unused capacity.
Allocated bytes additionally charge Vec capacity and all live manager
and public-program buffers. Compact histories retain no root array.

| Length | Profile | Append us | Digest/node payload MiB | Allocated MiB | Historical root us |
| ---: | --- | ---: | ---: | ---: | ---: |
| 65,536 | mmb | 3.819 | 22.98 | 40.50 | 0.046 |
| 65,536 | binary_flat | 3.718 | 6.00 | 6.03 | 17.202 |
| 65,536 | binary_nested | 3.653 | 6.00 | 6.04 | 17.102 |
| 65,536 | ternary_flat | 3.003 | 4.50 | 5.18 | 15.356 |
| 65,536 | ternary_nested | 3.081 | 4.50 | 5.19 | 14.378 |
| 531,441 | mmb | 3.853 | 186.48 | 328.00 | 0.141 |
| 531,441 | binary_flat | 3.573 | 48.65 | 96.05 | 21.783 |
| 531,441 | binary_nested | 3.813 | 48.65 | 96.06 | 21.377 |
| 531,441 | ternary_flat | 2.831 | 36.49 | 65.16 | 17.870 |
| 531,441 | ternary_nested | 3.029 | 36.49 | 65.18 | 17.997 |
| 1,000,003 | mmb | 3.769 | 350.92 | 648.00 | 0.220 |
| 1,000,003 | binary_flat | 3.604 | 91.55 | 96.05 | 22.691 |
| 1,000,003 | binary_nested | 3.859 | 91.55 | 96.08 | 22.865 |
| 1,000,003 | ternary_flat | 2.851 | 68.66 | 82.30 | 18.311 |
| 1,000,003 | ternary_nested | 3.230 | 68.66 | 82.32 | 19.758 |
| 1,048,576 | mmb | 3.780 | 367.97 | 648.00 | 0.181 |
| 1,048,576 | binary_flat | 3.583 | 96.00 | 96.04 | 23.193 |
| 1,048,576 | binary_nested | 3.965 | 96.00 | 96.05 | 25.853 |
| 1,048,576 | ternary_flat | 2.963 | 72.00 | 82.30 | 21.793 |
| 1,048,576 | ternary_nested | 3.050 | 72.00 | 82.33 | 18.201 |
| 1,594,323 | mmb | 3.834 | 559.50 | 656.00 | 0.194 |
| 1,594,323 | binary_flat | 3.560 | 145.96 | 192.07 | 23.730 |
| 1,594,323 | binary_nested | 3.883 | 145.96 | 192.09 | 22.468 |
| 1,594,323 | ternary_flat | 2.899 | 109.47 | 161.16 | 19.686 |
| 1,594,323 | ternary_nested | 3.051 | 109.47 | 161.18 | 19.273 |

The 25% leading payload reduction is the standard binary-versus-ternary
perfect-tree node-count saving. The exact formulas are in [README.md](README.md).
It is not a sublinear-space result or, by itself, a research novelty.

## Historical inclusion, both formats

Public checkpoint preparation is outside the query timers and measured
above. Generation includes all query-local shape work and bagging-hash
reconstruction. Canonical verification includes independent shape derivation.
Historical endpoints are sampled uniformly, then positions uniformly within
each endpoint. Every measured proof is checked.

| Length | Compact profile | Sized bytes | Sized generate us | Sized verify us | Canonical bytes | Canonical generate us | Canonical verify us |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 65,536 | binary_flat | 1081.2 | 15.662 | 16.627 | 911.8 | 15.383 | 24.937 |
| 65,536 | binary_nested | 1074.5 | 14.934 | 17.071 | 906.1 | 15.593 | 24.870 |
| 65,536 | ternary_flat | 1247.2 | 13.009 | 12.592 | 1058.4 | 13.771 | 19.078 |
| 65,536 | ternary_nested | 1195.5 | 14.904 | 11.908 | 1014.7 | 13.593 | 17.728 |
| 531,441 | binary_flat | 1311.9 | 19.064 | 19.973 | 1106.0 | 19.204 | 29.576 |
| 531,441 | binary_nested | 1285.2 | 19.769 | 19.859 | 1083.5 | 19.242 | 29.011 |
| 531,441 | ternary_flat | 1507.2 | 15.118 | 14.737 | 1278.9 | 15.280 | 21.309 |
| 531,441 | ternary_nested | 1440.4 | 18.509 | 13.802 | 1222.6 | 17.019 | 20.415 |
| 1,000,003 | binary_flat | 1405.4 | 22.008 | 20.961 | 1184.8 | 20.512 | 31.382 |
| 1,000,003 | binary_nested | 1347.5 | 21.896 | 20.748 | 1136.0 | 21.171 | 30.493 |
| 1,000,003 | ternary_flat | 1578.1 | 17.379 | 15.104 | 1339.2 | 17.267 | 22.535 |
| 1,000,003 | ternary_nested | 1526.5 | 17.367 | 14.208 | 1295.8 | 17.764 | 22.858 |
| 1,048,576 | binary_flat | 1399.6 | 22.004 | 21.718 | 1179.9 | 20.227 | 31.923 |
| 1,048,576 | binary_nested | 1345.5 | 22.238 | 20.854 | 1134.3 | 22.520 | 31.861 |
| 1,048,576 | ternary_flat | 1592.2 | 19.606 | 15.806 | 1351.1 | 17.481 | 24.040 |
| 1,048,576 | ternary_nested | 1535.2 | 19.043 | 14.523 | 1303.1 | 17.879 | 22.428 |
| 1,594,323 | binary_flat | 1437.7 | 20.689 | 21.734 | 1211.9 | 20.750 | 32.416 |
| 1,594,323 | binary_nested | 1368.0 | 21.674 | 20.815 | 1153.2 | 21.736 | 31.374 |
| 1,594,323 | ternary_flat | 1618.1 | 18.299 | 15.462 | 1373.0 | 17.624 | 24.755 |
| 1,594,323 | ternary_nested | 1560.2 | 19.636 | 14.399 | 1324.2 | 18.555 | 22.442 |

## Short queries still pay for canonical topology

| Length | Compact profile | Latest sized verify us | Latest canonical verify us | d=1 sized bytes | d=1 canonical bytes | d=1 sized verify us | d=1 canonical verify us |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 65,536 | binary_flat | 2.050 | 7.240 | 265.6 | 204.5 | 4.586 | 12.681 |
| 65,536 | binary_nested | 2.871 | 8.778 | 268.0 | 206.4 | 4.512 | 13.303 |
| 65,536 | ternary_nested | 2.099 | 7.417 | 286.7 | 221.8 | 4.820 | 12.098 |
| 531,441 | binary_flat | 1.327 | 7.084 | 268.9 | 207.1 | 4.514 | 14.349 |
| 531,441 | binary_nested | 1.417 | 6.663 | 291.4 | 225.1 | 5.286 | 15.022 |
| 531,441 | ternary_nested | 2.939 | 10.432 | 302.4 | 234.3 | 5.283 | 13.287 |
| 1,000,003 | binary_flat | 2.120 | 8.074 | 267.0 | 205.6 | 4.646 | 14.140 |
| 1,000,003 | binary_nested | 2.162 | 7.849 | 295.6 | 228.5 | 5.389 | 15.544 |
| 1,000,003 | ternary_nested | 2.400 | 7.524 | 293.5 | 227.2 | 5.004 | 13.362 |
| 1,048,576 | binary_flat | 2.274 | 8.445 | 268.4 | 206.8 | 4.558 | 14.848 |
| 1,048,576 | binary_nested | 3.901 | 11.353 | 296.6 | 229.2 | 5.355 | 15.634 |
| 1,048,576 | ternary_nested | 2.088 | 6.817 | 289.3 | 223.8 | 4.711 | 12.865 |
| 1,594,323 | binary_flat | 2.128 | 8.188 | 267.7 | 206.2 | 4.752 | 14.504 |
| 1,594,323 | binary_nested | 2.065 | 7.941 | 298.4 | 230.8 | 5.420 | 15.652 |
| 1,594,323 | ternary_nested | 2.122 | 10.330 | 292.3 | 226.2 | 4.862 | 13.479 |

All current-uniform, first-record, fixed-recency-256, and larger-increment
results remain in the raw evidence. No workload was removed after observing
its result. The previous materialized evidence has not been overwritten.

## Decision

This closes the missing compact-storage comparison for these prototypes.
It does not close the full research goal. Both encodings expose a remaining
obligation: sized proofs transmit structural fields, while the current
canonical verifier rebuilds metadata for the complete historical endpoint
even when the proof concerns one recent item or one append. Compact
historical proof generation also reconstructs hashes absent from the archive.

A continuation should distinguish removing that query-local metadata cost
from removing historical hash reconstruction. Speeding up the former alone
does not make compact proof generation O(log recency) or O(log increment).
The general-log SOTA goal remains active, with no novelty claim for arity
selection, mountain-only storage or omitting publicly determined fields.
