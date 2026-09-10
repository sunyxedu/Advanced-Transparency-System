# General-log Candidate Measurements

These measurements evaluate the active-path candidate in [GENERAL_LOG_RESEARCH.md](GENERAL_LOG_RESEARCH.md) and the later [completed-child forest](FOREST_RESEARCH.md). They do not establish a SOTA improvement. Both algebraic candidates remain substantially slower than hash references in measured append and verification operations; the full operation and payload tradeoffs are retained below.

Each artifact retains its original source fingerprints. The initial experiments predate public-power derivation; the named setup, batching, and forest sections use later revisions. Earlier setup timings must not be substituted for the newer derivation cost.

[Raw measurements and source fingerprints](../benchmarks/general-log-candidate-2026-09-09.json) record one release-mode run on an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2, and Rust 1.98.1. Both backends receive the same eight-byte records. Every measured append maintains or computes a current root. Candidate setup and initial storage allocation are timed separately.

| Records n | Configured capacity N | Height | Candidate append + root, µs | Hash append + root, µs | Candidate inclusion payload, bytes | Hash inclusion payload, bytes |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 16 | 3 | 1,604.0 | 1.59 | 240 | 128 |
| 256 | 256 | 4 | 1,644.4 | 1.11 | 336 | 256 |
| 1,024 | 65,536 | 5 | 2,002.3 | 1.32 | 432 | 320 |
| 4,096 | 65,536 | 5 | 2,000.3 | 1.58 | 432 | 384 |

Proof sizes sum compressed group elements or hashes and exclude checkpoints, records, indices, and general wire framing. The candidate does not yet implement a complete wire codec. All first, middle, last, and historical query measurements are preserved in the raw artifact; the height fixes inclusion payload size independently of query position.

At n=4,096, the candidate's interval `[floor(n/3), n)` has a 1,546-byte consistency payload, approximately 1.13 ms generation time, and 15.99 ms verification time. These include the authenticated divisor table openings. Shorter quotients alone would hide a substantial part of the actual consistency proof.

| Records n | Setup, ms | Historical cache, G1 elements | Shared quotient table, G1 elements | Hash cache, hashes |
|---:|---:|---:|---:|---:|
| 16 | 11.94 | 233 | 16 | 31 |
| 256 | 34.05 | 4,171 | 152 | 511 |
| 1,024 | 5,656.10 | 17,985 | 33,048 | 2,047 |
| 4,096 | 5,623.64 | 71,259 | 33,048 | 8,191 |

These are element counts, not resident-memory measurements. Public G2 divisors, their G1 authentication proofs, scalar metadata, record bytes, and allocator overhead are additional. G1 elements in Rust also occupy more memory than their compressed wire encodings. Setup uses public deterministic seed 901, so the parameters are unsuitable for deployment.

The small-depth analysis remains worth investigating, but it does not overcome the current constants, storage cost, or overprovisioning gap. At n=N=65,536, the payload formula predicts 432 bytes versus a 512-byte binary Merkle path; that is a structural calculation, not a measured speedup or a comparison against the strongest known schemes. The present results justify continuing work on aggregation, public parameter derivation, historical-cache compression, and capacity growth.

Reproduce with:

```sh
cargo run --locked --release --features algebraic --example general_log_scaling
```

Verification uses ten repetitions for the candidate and 200 for the fast hash baseline. Proof generation uses one sample. There are no confidence intervals, repeated independent process runs, or measurements of network service, signatures, or durable storage.

## Equal-capacity schedule experiment

The later [time/space analysis](SPACE_TIME_RESEARCH.md) identifies a linear-cache schedule. [Its raw results](../benchmarks/schedule-comparison-2026-09-09.json) record three rounds in one release-mode process, alternating schedule order. Both candidates have capacity 8,192 and store 4,096 identical records. Each round uses a different public experimental seed. The earlier artifact above remains a record of its own source version; its fingerprints are not presented as matching the later code.

| Metric | Shallow schedule, height 5 | Linear-cache schedule, height 7 | Hash baseline |
|---|---:|---:|---:|
| Median append including root, µs | 1,778.05 | 1,682.67 | 1.533 |
| Median setup, ms | 124.92 | 45.58 | No cryptographic setup |
| Historical cache, G1 points / hashes | 67,451 | 65,279 | 8,191 |
| Shared quotient table, G1 points | 680 | 194 | None |
| Inclusion payload, bytes | 432 | 624 | 384 |
| Prefix payload for 1,365 → 4,096, bytes | 1,546 | 2,126 | Not measured in this experiment |
| Median prefix verification, ms | 16.00 | 22.13 | Not measured in this experiment |

Relative to the shallow candidate, the linear-cache schedule reduces the counted historical points by 3.22%, the quotient table by 71.47%, and median append time by 5.36% in this run. The additional levels enlarge inclusion payloads by 44.44% and increase prefix verification time. These measured improvements within the candidate family are not a general improvement over hash logs: append remains approximately 1,098 times slower than the same-process baseline, and the counted group storage and proof payloads are larger.

The cache theorem is asymptotic; it does not predict a large cache reduction at this small capacity, where leaf-level rows dominate. Group-point counts also understate actual memory and exclude the additional parameter components. This experiment retains arbitrary historical queries and root publication after every append, but does not add confidence intervals or third-party SOTA measurements.

Reproduce with:

```sh
cargo run --locked --release --features algebraic --example schedule_scaling
```

## Public-power validation and derivation

[The setup artifact](../benchmarks/public-setup-2026-09-09.json) records one release-mode sample at each node width, on the same machine. Each sample separately measures generating two insecure test SRS inputs, validating their point/power relations, and deriving the node's tables from the validated powers. It does not measure an MPC ceremony or establish setup provenance.

| Node width B | Insecure input generation, ms | Deterministic validation, ms | Public table derivation, ms | Two-term pairing equations in validation | Derived quotient G1 points |
|---:|---:|---:|---:|---:|---:|
| 4 | 7.19 | 14.12 | 4.71 | 14 | 10 |
| 16 | 12.79 | 52.86 | 53.71 | 62 | 136 |
| 64 | 45.61 | 210.20 | 734.41 | 254 | 2,080 |
| 256 | 181.13 | 838.91 | 10,263.16 | 1,022 | 32,896 |

Validation includes input-array cloning, subgroup checks, and every consecutive power equation; it uses no probabilistic batching. Table derivation receives no trapdoors. At B=256, the two SRS inputs contain 514 G1 and 514 G2 points, or 74,016 compressed point bytes before framing. The quotient table is only one component of the derived parameters. These counts are not resident-memory measurements.

Public derivation closes an implementation gap in the conditional setup argument and adds measurable preprocessing cost. It does not establish a performance improvement. The single-process, single-sample measurements have no confidence intervals, and the public seed makes every generated input unsuitable for deployment.

```sh
cargo run --locked --release --features algebraic --example public_setup_scaling
```

## Shared-key randomized verification

[The batching artifact](../benchmarks/batched-verification-2026-09-09.json) records three rounds in one release-mode process. Both schedules have N=8,192 and n=4,096. Each deterministic/batched comparison uses the same proof object, with verification order and schedule order alternating by round. Batching includes fresh OS randomness, subgroup checks, group accumulation, all divisor terms, and the final pairing check. Its additional security condition is documented in [AGGREGATION_RESEARCH.md](AGGREGATION_RESEARCH.md).

| Median metric | Shallow, height 5 | Linear cache, height 7 | Hash baseline |
|---|---:|---:|---:|
| Append including root, µs | 1,722.09 | 1,615.18 | 1.433 |
| Current-first inclusion: deterministic verification, ms | 4.807 | 6.613 | 0.002813 |
| Same inclusion: batched verification, ms | 2.291 | 2.789 | Not applicable |
| Inclusion payload, bytes | 432 | 624 | 384 |
| Prefix verification: deterministic, ms | 15.355 | 21.190 | 0.003847 |
| Same prefix: batched verification, ms | 7.256 | 9.519 | Not applicable |
| Prefix payload, bytes | 1,546 | 2,126 | 416 |
| Historical cache, G1 points / hashes | 67,451 | 65,279 | 8,191 |

The prefix interval is 1,365 → 4,096. Shallow consistency changes from 16 separate two-term pairing equations to one seven-term multi-pairing; the deeper schedule changes from 22 equations to one eight-term multi-pairing. Inclusion uses one two-term equation in batch mode. Other group operations and subgroup checks remain in the measurements.

For the displayed inclusion query, batching improves verification by about 2.10× and 2.37× respectively; for consistency, about 2.12× and 2.23×. The raw artifact also retains current middle/last and historical-first queries. This comparison does not reduce proof bytes, cache space, append work, or proof-generation work. Even batched shallow inclusion remains roughly 815× slower than the hash reference, and batched shallow consistency roughly 1,886× slower, on this machine at this size.

| Median setup phase, ms | Shallow | Linear cache |
|---|---:|---:|
| Insecure input generation | 22.98 | 11.57 |
| Deterministic power validation | 103.91 | 51.13 |
| Public per-level table derivation | 251.73 | 77.69 |

These figures include two shared SRS sources, followed by separate per-level table allocations. They are not ceremony timings. The setup seeds are public and insecure; verifier randomness comes independently from the OS. One process and three rounds do not provide independent process measurements or confidence intervals, and no third-party SOTA implementation was measured.

The experiment supports keeping batching as an optional research optimization. It rejects the current implementation as the requested practical SOTA result. Closing a remaining multiplicative gap of this size needs evidence beyond further rearrangement of the same pairing checks.

```sh
cargo run --locked --release --features algebraic --example batch_scaling
```

## Published belt append comparator

[The belt artifact](../benchmarks/belt-append-bounded-2026-09-09.json) records three rounds in one release-mode process on the same machine, alternating scheme order. Both implementations retain leaf and internal mountain hashes and process identical eight-byte indices. Each append maintains or computes its current root. No raw record payloads are retained in either implementation. An [earlier run](../benchmarks/belt-append-2026-09-09.json) is preserved separately; the displayed repeat followed a tighter maximum-size check that bounds the benchmark's hash counter as well as its archive index. The tested sizes and methodology are unchanged.

| n | Belt median append/root, µs | Cached RFC tree, µs | Measured RFC/belt ratio | Belt internal hashes per append, average / maximum | RFC internal hashes per append, average / maximum |
|---:|---:|---:|---:|---:|---:|
| 4,096 | 0.883 | 1.448 | 1.64× | 3.458 / 5 | 6 / 12 |
| 65,536 | 0.919 | 1.889 | 2.06× | 3.496 / 5 | 8 / 16 |
| 1,048,576 | 0.912 | 2.323 | 2.55× | 3.500 / 5 | 10 / 20 |

Hash counts exclude the one leaf hash performed in both schemes. Belt branch calls are instrumented. For an RFC-tree append at zero-based index i, merging plus root folding takes popcount(i) internal hashes; those counts are calculated outside timed work. The belt implementation follows the published topology, with SHA-256 leaf/branch domains and omitted unary bagging nodes. Its average hash count is therefore not the paper's exact encoding/counting convention.

At n=1,048,576 the mountain archive contains 2,097,132 hashes for the belt and 2,097,151 for the RFC tree. Both are linear. The belt also retains its peak/range manager; the artifact reports its allocated buffers separately. The nineteen-hash archive difference is not evidence of a total-space improvement. These are logical counts and buffer allocations, not RSS measurements.

This result strengthens the baseline: the **published** belt approach outperforms this repository's RFC root-maintenance implementation in the measured operation. It supplies no new ATS SOTA result. That benchmark version had no inclusion or consistency proof-serving API, and did not implement an interoperable belt protocol. Thus this table must not be extended to historical-query latency, proof size, or full service performance. The later [historical-query experiment](#published-belt-historical-queries) is recorded separately. Vector allocations remain amortized, despite the bounded logical hash work. One process and three rounds provide neither independent process samples nor confidence intervals.

The comparison and the distinction between dictionary and chronological-log lower bounds are discussed in [FRONTIER_RESEARCH.md](FRONTIER_RESEARCH.md).

```sh
cargo run --locked --release --example belt_scaling
```

## Completed-child forest

[The forest artifact](../benchmarks/completed-forest-2026-09-09.json) contains 99 measurement rows from three rounds in one release-mode process. Both algebraic candidates have n=4,096 and N=8,192, and use the same validated public parameters for each schedule. Their lifetimes do not overlap. Schedule order, candidate order, and direct/batched verification order alternate by round. Setup has separate rows; hash baselines run before or after the candidates according to round parity. Each append maintains or computes its root.

| Median metric | Shallow active path | Shallow forest | Linear-cache active path | Linear-cache forest |
|---|---:|---:|---:|---:|
| Append with root, µs | 1,719.40 | 1,395.81 | 1,611.38 | 1,111.22 |
| Retained historical G1 elements | 67,451 | 49,779 | 65,279 | 48,827 |
| G1 cache elements at empty log initialization | 71 | 0 | 57 | 0 |
| Current-first inclusion generation, µs | 2.375 | 3.042 | 1.416 | 3.125 |
| Current-first inclusion, bytes | 432 | 480 | 624 | 672 |
| Current-first batched verification, ms | 2.271 | 2.138 | 2.808 | 2.679 |
| Historical-first inclusion generation, µs | 640.417 | 7.500 | 725.833 | 8.542 |
| Historical-first inclusion, bytes | 432 | 576 | 624 | 800 |
| Historical checkpoint reconstruction, µs | 406.875 | 6.417 | 625.709 | 8.250 |
| Consistency generation, µs | 1,153.292 | 9.750 | 1,722.041 | 11.084 |
| Consistency, bytes | 1,546 | 1,402 | 2,126 | 1,838 |
| Consistency direct verification, ms | 15.348 | 11.358 | 21.173 | 15.100 |
| Consistency batched verification, ms | 7.295 | 5.974 | 9.520 | 7.414 |

Historical-first means index 0 at size 1,365, requested after building 4,096 records. The consistency interval is 1,365 → 4,096. The raw artifact also includes current middle/last queries and all individual samples. Verification uses the same proof object for each direct/batched pair and includes fresh OS randomness in batch mode.

Within the candidate family, the forest reduces counted group storage by 26.20% and 25.20%, and append latency by 18.82% and 31.04%, respectively. Historical inclusion generation improves by about 85× in both schedules; consistency generation improves by about 118× and 155×. These gains follow the removal of active-child corrections and the completed-only witness cache. They do not apply uniformly to every operation: current-first proof generation is slower here, and inclusion payloads grow. Empty proof-cache allocation is zero, but per-level metadata and all shared parameters still exist.

The instrumented completed-child insertion counts are `[4096,2048,1024,256,16]` for the shallow forest and `[4096,2048,1024,512,256,64,8]` for the linear-cache forest. These equal floor(n/C[l-1]) at each level. The retained group counts match the triangular-row formulas in [FOREST_RESEARCH.md](FOREST_RESEARCH.md#historical-witness-storage). This verifies the counted implementation behavior at these sizes; the asymptotic summability argument is separate.

| Same-process reference metric | Cached RFC tree | Published belt topology |
|---|---:|---:|
| Append with root, µs | 1.488 | 0.924 |
| Stored archive hashes | 8,191 | 8,180 |
| Current-first inclusion verification, µs | 2.956 | Not implemented |
| Current-first inclusion, bytes | 384 | Not implemented |
| Consistency verification, µs | 3.876 | Not implemented |
| Consistency, bytes | 416 | Not implemented |

The algebraic candidates retain raw records; the hash comparators retain only their hashes. The group/hash counts above exclude raw records in both comparisons and are not resident-memory measurements. The belt version measured here had separate manager buffers and no proof-serving API. These limitations prevent extending its append row into an unmeasured end-to-end comparison.

The linear-cache forest still takes roughly 1,203× the belt's measured append time. Its batched current-first inclusion verification is about 906× the RFC reference, and its batched consistency verification about 1,913×. Both forest inclusion and consistency payloads exceed the RFC reference in these displayed queries. The measured gains therefore support the new algorithm as research progress, **not the requested practical SOTA result**.

Public setup seeds remain insecure. The experiment has one process, three rounds, and no confidence intervals, network, storage I/O, signatures, or gossip. It retains a fixed capacity and does not establish novelty. Source hydration completed before the timed workload; no test suite was run concurrently with the benchmark.

```sh
cargo run --locked --release --features algebraic --example forest_scaling
```

## Optional public update precomputation

[The precomputation artifact](../benchmarks/precomputed-forest-2026-09-09.json) contains 111 rows from three rounds in one release-mode process. It compares the completed-child forest with coefficients derived on use against the same forest with a public ordinary-opening update table and batched row normalization. Both modes use identical public powers, records, widths, capacity N=8,192, and occupancy n=4,096. The two parameter/log lifetimes do not overlap. Mode order, schedule order, and direct/batched verification order alternate by round. Shared power generation/validation, per-mode parameter derivation, and optional precomputation are separate rows.

| Median metric | Shallow, derived on use | Shallow, precomputed | Linear cache, derived on use | Linear cache, precomputed |
|---|---:|---:|---:|---:|
| Append with root, µs | 1,392.27 | 937.90 | 1,102.75 | 823.10 |
| Ordinary update table, additional G1 elements | 0 | 1,304 | 0 | 352 |
| Optional precomputation, ms | 0 | 172.35 | 0 | 41.34 |
| Other public per-level derivation, ms | 248.02 | 247.98 | 76.75 | 77.46 |
| Retained historical G1 elements | 49,779 | 49,779 | 48,827 | 48,827 |
| Current-first inclusion generation, µs | 2.833 | 2.459 | 2.666 | 3.041 |
| Current-first inclusion payload, bytes | 480 | 480 | 672 | 672 |
| Current-first batched verification, ms | 2.164 | 2.145 | 2.672 | 2.662 |
| Historical-first inclusion generation, µs | 7.000 | 7.875 | 9.125 | 9.375 |
| Historical-first inclusion payload, bytes | 576 | 576 | 800 | 800 |
| Consistency generation, µs | 9.042 | 8.542 | 10.042 | 9.958 |
| Consistency payload, bytes | 1,402 | 1,402 | 1,838 | 1,838 |
| Consistency batched verification, ms | 5.940 | 5.936 | 7.392 | 7.365 |

The additional table contains exactly sum B[l]^2 points. Those counts correspond to 62,592 and 16,896 bytes of compressed G1 payload, respectively; they are not Rust allocation sizes or total parameter sizes. Existing quotient tables, divisor/authentication data, and field elements remain allocated. Both modes retain the same raw records and historical rows. Hash references omit raw record storage, as in the preceding experiments.

Precomputation lowers measured append latency by 32.64% and 25.36%. Current and historical checkpoints agree across modes, every measured query passes both verifiers, and proof sizes agree. The protocol and verifier algorithm are unchanged; small verification timing differences are measurement variation, not a new verifier optimization. Generation timings are single samples per query and vary in both directions. No claim is made that precomputation accelerates arbitrary historical proof generation.

Historical-first still means position 0 at size 1,365, after building 4,096 records. Consistency covers 1,365 → 4,096. The artifact includes all rounds, current middle/last queries, direct verification, setup phases, and source fingerprints checked before and after the run. Fresh OS randomness is included in batched verification timings; public setup seeds are separate and insecure.

| Same-process reference metric | Cached RFC tree | Published belt topology |
|---|---:|---:|
| Append with root, µs | 1.470 | 0.936 |
| Current-first inclusion verification, µs | 2.981 | Not implemented |
| Consistency verification, µs | 4.113 | Not implemented |

Even with precomputation, the linear-cache forest's append time is about 879× the belt reference. Its batched inclusion and consistency verification are about 893× and 1,791× the RFC reference for the displayed queries. Precomputation leaves all asymptotic costs unchanged and adds public parameter storage; it does **not** establish the requested SOTA improvement in time and space. The coefficient derivation and equivalence argument are in [FOREST_RESEARCH.md](FOREST_RESEARCH.md#optional-public-update-precomputation).

The experiment uses one process and three rounds, without confidence intervals or network, storage I/O, signature, or gossip costs. No tests ran concurrently with the timed workload. It retains the experimental fixed-capacity and setup assumptions. The belt version used in this artifact supplied append/root measurements only, with no proof-serving API.

```sh
cargo run --locked --release --features algebraic --example precomputed_scaling
```

## Published belt historical queries

[The historical-query artifact](../benchmarks/belt-historical-2026-09-09.json) contains 216 rows from three rounds in one release-mode process. It compares the new belt proof reference with this repository's cached RFC hash tree. Both process identical eight-byte indices and retain hashes rather than raw records. Size order and scheme order alternate by round; scheme lifetimes do not overlap. Every append maintains or computes its root. Each checkpoint, proof-generation, and verification timing is the average of 200 consecutive calls; tables report the median of the three round averages. Every measured proof passes its detached verifier.

The RFC reference uses RFC leaf/branch hashing and the repository's compact-range consistency format, not the minimal RFC consistency-proof wire format. The belt uses the published topology with the encoding differences described in [BELT_REFERENCE.md](BELT_REFERENCE.md). Both are local implementations, not third-party performance measurements. Checkpoint reconstruction is timed separately from proof generation. Consistency timings receive both endpoint checkpoints already computed.

| Stored records | Belt append/root, µs | RFC append/root, µs | Belt archive hashes | RFC archive hashes |
|---:|---:|---:|---:|---:|
| 4,096 | 0.897 | 1.452 | 8,180 | 8,191 |
| 65,536 | 0.932 | 1.876 | 131,056 | 131,071 |
| 1,048,576 | 0.897 | 2.282 | 2,097,132 | 2,097,151 |

Append behavior is unchanged by adding proof serving. At the largest size, the belt additionally allocates 4,256 bytes in manager buffers. The artifact records archive buffer allocation separately. Both archives remain linear; the nineteen-hash difference is not an asymptotic total-space improvement. Query metadata is temporary, and neither logical counts nor buffer capacities are RSS measurements.

At stored size 1,048,576, the six inclusion queries give:

| Checkpoint size and position | Belt / RFC payload, bytes | Belt / RFC generation, µs | Belt / RFC verification, µs |
|---|---:|---:|---:|
| 1,048,576; first | 1,216 / 640 | 5.030 / 0.223 | 11.081 / 4.417 |
| 1,048,576; middle | 1,184 / 640 | 4.406 / 0.178 | 10.830 / 4.422 |
| 1,048,576; last | 64 / 640 | 2.565 / 0.187 | 2.587 / 4.132 |
| 349,525; first | 864 / 608 | 5.276 / 1.894 | 8.271 / 4.345 |
| 349,525; middle | 864 / 608 | 5.569 / 1.962 | 8.132 / 4.199 |
| 349,525; last | 32 / 288 | 6.385 / 0.099 | 2.088 / 2.037 |

Reconstructing the historical checkpoint at size 349,525 takes 7.160 µs for the belt and 1.866 µs for the RFC tree in the first-position row. The latest checkpoint is cached in both. Historical belt proofs reconstruct relevant bagging hashes from the mountain archive, so a shorter proof does not imply cheaper generation. The reference also builds O(log n) metadata for each query, including last-position proofs.

The five consistency intervals at the same stored size give:

| Old → new size | Belt / RFC payload, bytes | Belt / RFC generation, µs | Belt / RFC verification, µs |
|---|---:|---:|---:|
| 1,048,575 → 1,048,576 | 96 / 672 | 4.290 / 0.191 | 4.504 / 8.357 |
| 349,525 → 1,048,576 | 1,248 / 672 | 6.608 / 0.228 | 14.727 / 6.436 |
| 349,525 → 349,526 | 128 / 352 | 8.005 / 0.128 | 4.710 / 4.173 |
| 524,288 → 1,048,575 | 1,216 / 640 | 6.667 / 0.197 | 17.618 / 4.272 |
| 1 → 1,048,576 | 1,248 / 672 | 5.334 / 0.201 | 11.394 / 4.606 |

The latest single-append proof contains three hashes at all three measured powers of two. The historical single-append proof contains four hashes at the three sampled historical endpoints. These are measured instances; the general bound and its metadata caveat are analyzed in [the reference note](BELT_REFERENCE.md#complete-cost-accounting). No workload weighting combines these rows into a favorable aggregate score.

The comparison now includes arbitrary historical interfaces, and exposes benefits and costs that the append-only artifacts could not measure. Belt append/root maintenance and some short proofs are faster here, while its old-position inclusion, large-interval verification, and all displayed proof-generation timings are worse. This is useful prior-art coverage, **not a new ATS SOTA result or componentwise superiority**.

Source fingerprints match before and after the run. Targeted stable and Rust 1.85 proof tests passed before timing, and no test suite ran concurrently. The artifact has one process and three rounds, without independent process samples or confidence intervals. It excludes network, storage I/O, signatures, and gossip. Earlier artifacts retain their original source fingerprints and measurements; the new module does not retroactively add proof results to them.

```sh
cargo run --locked --release --example belt_queries
```

## Coefficient prefix cost screen

[The coefficient artifact](../benchmarks/coefficient-screening-2026-09-09.json) records 81 rows from three rounds in one release-mode process. It is an optimistic local arithmetic screen, **not an end-to-end coefficient log implementation**. Each local width equals its exponent bound q. The timed update performs only C<-C+v[j]P_(j+1), including affine normalization. The 256 updates per sample repeatedly fill a local vector from zero. Record-to-field hashing, all witness-cache updates, historical retention, and checkpoint encoding are excluded.

| Local width q | Commitment update only, µs | Public G1/G2 payload, bytes | Direct verifier payload, bytes | Current-first opening verification, ms | Half-to-full prefix verification, ms |
|---:|---:|---:|---:|---:|---:|
| 2 | 80.073 | 480 | 864 | 1.182 | 0.796 |
| 4 | 82.019 | 864 | 1,056 | 1.180 | 0.807 |
| 16 | 90.887 | 3,168 | 2,208 | 1.154 | 0.815 |
| 64 | 98.824 | 12,384 | 6,816 | 1.164 | 0.798 |
| 256 | 99.681 | 49,248 | 25,248 | 1.157 | 0.827 |

Each displayed query timing is the median of three averages over 20 consecutive calls. The raw artifact also retains historical-first and single-append prefix queries. Every measured proof verifies. Proper local proofs contain one G1 element, or 48 compressed bytes, excluding claims, tags, checkpoints, and framing. The verifier retains a linear G2 power table and a precomputed target-group element; its payload column includes both. These are serialized payload counts, not Rust allocation sizes or RSS.

The screen recomputes proofs from provided coefficient vectors rather than maintaining historical witnesses. For example, generating the half-to-full quotient at q=256 takes 2.348 ms. That timing cannot be substituted for the forest's cached proof-generation cost, and the screen does not claim its arbitrary historical interfaces are implemented as a log service.

| Local width q | Insecure power generation, ms | Deterministic power validation, ms | Verifier-key derivation, ms |
|---:|---:|---:|---:|
| 2 | 0.837 | 3.469 | 0.644 |
| 4 | 1.765 | 8.563 | 0.648 |
| 16 | 7.219 | 38.403 | 0.634 |
| 64 | 29.264 | 158.046 | 0.645 |
| 256 | 117.916 | 642.943 | 0.648 |

Validation checks the unique omitted G1 power, both source groups, and a pairing bridge across the omission, totaling 3q-2 deterministic two-term equations. Key derivation clones the G2 table and computes the target-group value. Neither stage establishes setup secrecy or erasure. These public-seed inputs remain unsuitable for deployment.

Same-process hash references append 65,536 eight-byte records, including leaf hashing, root maintenance, and their authentication archives. Their median append/root times are 0.959 µs for the belt and 1.966 µs for the cached RFC tree. The narrowest coefficient node's commitment update alone is about 83.5 times the belt's full measured append/root operation. The local node widths and hash log size differ, and functionality is deliberately incomplete on the coefficient side: this comparison screens a necessary per-record operation for the proposed forest substitution, not two equally implemented systems. It rules out claiming a practical win from **this implementation**; it is not a lower bound on every possible coefficient construction or arithmetic optimization.

The local prefix reduction additionally requires the Algebraic Group Model, as stated in [COEFFICIENT_PREFIX.md](COEFFICIENT_PREFIX.md). Smaller prover arrays therefore coexist with larger direct verifier parameters, unresolved unrestricted-adversary security, and an unfavorable commitment-update cost. This version is retained as research evidence rather than integrated as the requested SOTA backend.

Bound order alternates by round, with hash references before local screens on odd rounds and after them on even rounds. Fifteen distinct deterministic public seeds avoid reusing a secret across different local omitted exponents; a composed shared-secret hierarchy would instead require one global bound and omission. An [initial shared-seed run](../benchmarks/coefficient-screening-shared-seed-2026-09-09.json) is preserved separately and is not used in these tables. It was also an insecure fixture, not a valid composed setup.

The final artifact's source fingerprints match before and after timing. All 44 tests and the four targeted Rust 1.85 tests passed before the experiment; subsequent code changes were limited to benchmark seed selection and formatting. Clippy passed on the final source. No tests ran concurrently with timing. One process and three rounds provide no confidence intervals or independent process samples. Network, storage I/O, signatures, and gossip are excluded.

```sh
cargo run --locked --release --features algebraic --example coefficient_screening
```

## Third-party WHIR static screen

[The WHIR artifact](../benchmarks/whir-static-2026-09-09.json) contains 18 fresh-process measurements: three processes for each of three vector sizes and two decoding regimes. It uses the authors' [unmodified Rust benchmark](https://github.com/WizardOfMenlo/whir/blob/c03a4a512bd904562a22e14bc7b3064392448b99/src/bin/benchmark.rs) at commit `c03a4a512bd904562a22e14bc7b3064392448b99`, with the pinned lockfile. The machine and Rust toolchain match the preceding experiments. The upstream release profile uses fat LTO; default parallel features are disabled and `RAYON_NUM_THREADS=1`. Upstream requires Rust 1.87; this external experiment does not change ATS's Rust 1.85 requirement or dependencies.

The requested nominal security is 128 bits with zero proof-of-work budget, inverse rate 2, folding factors 4, Goldilocks cubic extension, BLAKE3, and one multilinear evaluation. Unique and Johnson are explicit upstream decoding settings; the conjectural Capacity setting is not selected. Configuration reports are retained separately and contain no proof-of-work-budget warning. These are reported settings and upstream estimates, not independently certified concrete security.

| Input field elements N | Decoding | Commit + open, ms | Verification, µs | Transcript + hints, bytes | Process peak RSS, MiB |
|---:|---|---:|---:|---:|---:|
| 4,096 | Unique | 1.952 | 516.866 | 154,736 | 4.719 |
| 4,096 | Johnson | 1.956 | 369.541 | 90,456 | 4.391 |
| 65,536 | Unique | 31.845 | 847.466 | 273,464 | 13.188 |
| 65,536 | Johnson | 33.353 | 545.255 | 148,856 | 14.047 |
| 1,048,576 | Unique | 587.517 | 1,270.328 | 431,840 | 187.078 |
| 1,048,576 | Johnson | 590.807 | 709.207 | 214,744 | 206.859 |

Each entry is the median across three processes. Verifier entries divide the upstream total by its 100 repetitions and include the final linear-form check. Prover entries include commitment and opening; configuration and construction of the expected evaluation are outside the timed region. Proof length is the upstream `narg_string.len() + hints.len()`, including the commitment transcript. Its byte count can vary across random transcripts. Peak RSS is the macOS `/usr/bin/time -l` whole-process maximum, including the upstream low-degree test run that precedes each PCS run. It is not retained log authentication state, a historical witness cache, or a measurement of the PCS alone.

The unmodified benchmark commits source-field scalars 0,...,N-1 and evaluates their multilinear extension at the all-zero Boolean point, which selects the first position. It does not encode arbitrary byte records, append incrementally, serve historical checkpoints, or prove prefix consistency. These measurements therefore cannot establish a matched advantage or disadvantage against the earlier log timings. The different hash function and release settings would also need alignment for such a comparison. The [code-based research note](CODE_COMMITMENT_RESEARCH.md) analyzes why static commitment speed does not resolve the update requirement.

Size order and decoding order alternate across rounds; the upstream low-degree-test-before-PCS order remains fixed. All measured proofs pass the upstream verifier calls. The artifact records commands, stdout, resource reports, six separate configuration probes, source fingerprints, binary fingerprint, and dependency revision. Tracked upstream files and recorded source fingerprints agree before and after timing. No ATS test suite ran concurrently. There are three independent processes per configuration, but no confidence intervals, networking, storage I/O, signatures, or gossip measurements. The upstream repository identifies itself as an academic prototype without careful code review.

To reproduce one configuration in a fresh working directory, first obtain and build the pinned source:

```sh
git clone https://github.com/WizardOfMenlo/whir.git tmp/third-party/whir
git -C tmp/third-party/whir checkout --detach c03a4a512bd904562a22e14bc7b3064392448b99
cargo build --manifest-path tmp/third-party/whir/Cargo.toml --locked --release --no-default-features --bin benchmark --bin main
```

Then run the built binary from an empty directory, using its absolute path:

```sh
RAYON_NUM_THREADS=1 /usr/bin/time -l /absolute/path/to/whir/target/release/benchmark \
  -l 128 -p 0 -e 1 -r 1 --reps 100 -i 4 -k 4 \
  -f Goldilocks3 --hash Blake3 -d 20 --decoding-regime Johnson
```

The binary writes `outputs/bench_output.json` relative to that directory. Use separate directories for the three runs, both modes, and exponents 12, 16, and 20. The artifact's configuration probes invoke the companion `main` binary with the same settings. These commands follow the inspected CLI source at the pinned revision; its README examples do not all match the current CLI.
