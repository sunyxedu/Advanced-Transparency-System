# Direct canonical inclusion measurements, 2026-09-18

Direct path arithmetic removes most of the extra cost of our previous
full-endpoint canonical verifier. It remains close to, and usually slower
than, the verifier that receives explicit sizes and directions. These
results do not establish a new cryptographic construction or SOTA dominance.

Raw evidence: [all 45 runs](measurements-2026-09-18.json), SHA-256
`007ea06943ea8cbd7024f916b0e2a77c0656717f8d590ce4b5895fa76d61e44f`.

Measured commit: `cc3f596eeda06309e2567ffbcf94c515b4cedf93`; worktree clean at start.
Host: Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz; sequential shuffled processes on one pinned CPU.
SHA-384, eight-byte records, three repetitions, 256 queries per mode,
eight verification repetitions. Method order rotates across seeds.
Times below are medians of runs, not confidence intervals. The two
canonical verifiers receive the identical digest vector, checkpoint
and record. Source append, proof generation, checkpoint lookup, program
compilation, parsing and signatures are excluded from client timers.

## Uniform historical inclusion

Each query chooses a historical length uniformly, then a position
uniformly within that length. No checkpoint or query cache is used.
The source archive and all hashes are unchanged between the methods.

| Maximum length | Topology | Sized bytes | Canonical bytes | Sized us | Reconstructed canonical us | Direct canonical us | Direct shape us |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 65,536 | flat | 1081.2 | 911.8 | 16.685 | 24.887 | 17.483 | 0.625 |
| 65,536 | nested0 | 977.0 | 824.0 | 15.690 | 23.132 | 16.513 | 0.714 |
| 65,536 | nested8 | 1074.5 | 906.1 | 17.414 | 25.133 | 17.856 | 0.710 |
| 531,441 | flat | 1311.9 | 1106.0 | 21.416 | 30.068 | 21.566 | 0.711 |
| 531,441 | nested0 | 1173.2 | 989.2 | 18.614 | 27.762 | 19.578 | 0.852 |
| 531,441 | nested8 | 1285.2 | 1083.5 | 20.038 | 29.340 | 20.721 | 0.755 |
| 1,000,003 | flat | 1405.4 | 1184.8 | 21.772 | 30.940 | 22.805 | 0.718 |
| 1,000,003 | nested0 | 1244.4 | 1049.2 | 19.791 | 29.977 | 20.678 | 0.814 |
| 1,000,003 | nested8 | 1347.5 | 1136.0 | 20.637 | 30.759 | 21.841 | 0.817 |
| 1,048,576 | flat | 1399.6 | 1179.9 | 22.406 | 32.164 | 23.104 | 0.759 |
| 1,048,576 | nested0 | 1246.9 | 1051.2 | 19.300 | 28.939 | 20.375 | 0.784 |
| 1,048,576 | nested8 | 1345.5 | 1134.3 | 21.255 | 31.611 | 21.912 | 0.745 |
| 1,594,323 | flat | 1437.7 | 1211.9 | 22.786 | 32.716 | 23.526 | 0.773 |
| 1,594,323 | nested0 | 1268.5 | 1069.4 | 19.569 | 30.301 | 20.347 | 0.872 |
| 1,594,323 | nested8 | 1368.0 | 1153.2 | 22.350 | 32.219 | 22.534 | 0.775 |

Across these 15 cells, median paired reconstructed/direct speed ratios
range from 1.36 to 1.50. Median paired
direct/sized overhead ranges from 0.4% to
6.4%. The comparisons are against local Rust
implementations; the authors' MMB implementation was not benchmarked.

Sized logical proofs use 8 + 57K bytes for K siblings. Both canonical
methods use 8 + 48K bytes. Direct path arithmetic saves no additional
bytes over the previous canonical format; it computes the missing
public structure more efficiently. This is a logical in-memory format
comparison, not a serialized network-protocol benchmark.

## Latest-record inclusion

| Length | Topology | Canonical bytes | Sized us | Reconstructed canonical us | Direct canonical us | Direct shape ns |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 65,536 | flat | 104 | 2.173 | 7.710 | 2.265 | 80.4 |
| 65,536 | nested0 | 152 | 3.210 | 8.939 | 3.144 | 239.8 |
| 65,536 | nested8 | 152 | 3.200 | 9.147 | 3.257 | 164.1 |
| 531,441 | flat | 56 | 1.291 | 7.483 | 1.450 | 123.6 |
| 531,441 | nested0 | 104 | 2.207 | 8.267 | 2.344 | 186.2 |
| 531,441 | nested8 | 56 | 1.368 | 7.195 | 1.410 | 142.6 |
| 1,000,003 | flat | 104 | 2.227 | 8.075 | 2.292 | 82.4 |
| 1,000,003 | nested0 | 152 | 3.303 | 9.004 | 3.285 | 290.7 |
| 1,000,003 | nested8 | 104 | 2.135 | 8.367 | 2.295 | 159.3 |
| 1,048,576 | flat | 104 | 2.173 | 7.928 | 2.410 | 81.0 |
| 1,048,576 | nested0 | 200 | 3.917 | 11.772 | 3.978 | 183.9 |
| 1,048,576 | nested8 | 200 | 4.133 | 12.033 | 4.412 | 199.8 |
| 1,594,323 | flat | 104 | 2.159 | 8.145 | 2.362 | 90.5 |
| 1,594,323 | nested0 | 152 | 3.281 | 9.367 | 3.207 | 239.8 |
| 1,594,323 | nested8 | 104 | 2.286 | 8.121 | 2.384 | 125.6 |

Median paired reconstructed/direct speed ratios range from
2.68 to 5.14 here. These cells
isolate short-proof behavior and are not substituted for arbitrary
historical queries in the general-log comparison.

The raw file also retains every first-record, current-uniform and
fixed-recency (2, 16, 256) result. The path-only time is measured
separately; subtracting it from independently measured total times
would not produce a reliable isolated hashing measurement.

## Scope and next obligation

The direct verifier uses no compiled public-program heap allocation.
It still uses executable code and a temporary O(proof length) path.
The recorded zero program bytes must not be read as zero client memory.
Portable selection takes at most six partition steps at the admitted
u64 capacity; the unbounded analysis charges O(log word bits).

This stage validates the implementation of a query-local shape
algorithm. It does not accelerate prefix consistency verification,
compact historical root lookup, or the reconstruction of bagging hashes
during proof generation. Records are eight bytes in this benchmark;
no end-to-end CT deployment performance or concrete post-quantum security
level follows. Neither omitted structural fields nor arithmetic indexing
alone is being claimed as sufficient novelty for the research goal.

The general transparency-log SOTA goal remains open.
