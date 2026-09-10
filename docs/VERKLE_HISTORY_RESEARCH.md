# Verkle proof costs and cumulative historical deltas

Research date: 2026-09-10. This review supplies two concrete comparison corrections: the inspected width-256 multiproof occupies 576 bytes, and a retained delta must account for all changes since its base. An exact model exposes a square-root space tradeoff within that delta representation. **These results do not establish a new general transparency log, a SOTA improvement, or a cryptographic security reduction.**

## Primary sources and implementation scope

The reviewed paper is Crisci, Schüler, Jordan and Scholz's [SonicDB S6, version 2](https://arxiv.org/pdf/2604.06579v2), dated May 18, 2026. It describes an archival Verkle database with direct references from delta nodes to base nodes. Sections 2–3, the pipeline and evaluation material were inspected; PDF pages 6, 9 and 10 were also rendered and read. Table 1's witness-size claim and Section 3's aggregate delta estimate motivate the checks below. This is a selected-section review, not a reproduction of the paper's database experiments.

The [Carmen source](https://github.com/0xsoniclabs/carmen/tree/2ba5a275009662a54dd58472563faa4f3603ee03/rust) was inspected at revision `2ba5a275009662a54dd58472563faa4f3603ee03`. Its [opening wrapper](https://github.com/0xsoniclabs/carmen/blob/2ba5a275009662a54dd58472563faa4f3603ee03/rust/src/database/verkle/crypto/opening.rs) invokes `ipa-multipoint`. The lockfile pins that dependency to `c2016b76d2c309938474c3862d1c17b595d67b63`. The new standalone harness builds the dependency at that revision; it neither copies Carmen code nor builds the database. Carmen contains working opening interfaces, so this review does not claim that it lacks proofs.

## Detached proof size and actual primitive measurements

The pinned [IPA serializer](https://github.com/psalz/rust-verkle/blob/c2016b76d2c309938474c3862d1c17b595d67b63/ipa-multipoint/src/ipa.rs) emits eight left points, eight right points and one scalar for width 256. The [multiproof serializer](https://github.com/psalz/rust-verkle/blob/c2016b76d2c309938474c3862d1c17b595d67b63/ipa-multipoint/src/multiproof.rs) adds one point. With 32-byte compressed elements, the exact total is

```text
32 * (2 log2(256) + 1 + 1) = 576 bytes.
```

This is the proof object alone. It omits the statements, queried positions, path commitments, framing and authentication to a trusted root. Consequently the paper's below-150-byte headline cannot be used as a detached single-query cost for this pinned format. Amortization across openings is a different quantity; it does not shrink the object sent for a single independent batch.

The [Rust harness](../benchmarks/verkle-opening/src/main.rs) generated nine distinct fixtures across three sequential processes and executed each proof three times. All 27 computations produced exactly 576 bytes, verified after checked compressed decoding, and rejected a changed claimed value. Each batch opens one position in each of q independently generated commitments. These statements do not form an authenticated trie path.

| Openings q | Proof object | Proof bytes / q | Median proving | Median decode + verify |
|---:|---:|---:|---:|---:|
| 1 | 576 B | 576 B | 30.064 ms | 4.028 ms |
| 8 | 576 B | 72 B | 29.927 ms | 4.205 ms |
| 64 | 576 B | 9 B | 31.078 ms | 5.188 ms |

Each median pools nine timed repetitions across the three processes. Measurements use Rust 1.98.1, one Rayon thread, and the local Apple M4 Pro host. They include the API's owned input clones during proving and validated decoding during verification. Fixture creation, initial commitments, serialization and root authentication are excluded. Repeated timings within a fixture are not independent security experiments.

CRS generation plus weight preprocessing took 17.18–17.68 ms. The compressed CRS payload is 8,224 bytes; the two weight arrays contain another 32,704 bytes of scalar payload. Each independent polynomial has 8,192 bytes of scalar payload, before clones and temporary storage. The three whole-process maximum resident sets were 6,029,312–6,094,848 bytes; those measurements cannot be assigned to an individual algorithm. This setup regenerates fixed public generators and checks them against the embedded CRS, whereas an application can load its pinned parameters.

The verifier's source still processes the supplied commitments and a width-sized generator relation. Logarithmic IPA proof length therefore does not imply logarithmic total verifier arithmetic when width varies. Batching also requires all statements in that batch to be supplied or reconstructed. These observations follow from the pinned verifier and do not assert a lower bound for every IPA construction. No complete SonicDB benchmark or matched general-log comparison was run.

## Exact cost of retaining cumulative deltas

Consider the following explicit representation. A base stores W value cells. A delta stores a direct base reference and the current values of all distinct positions changed since that base. A fresh base is written as soon as the number of those positions exceeds a threshold tau, with 1 <= tau < W. Every version remains available. Delta-to-delta chains are forbidden.

First use one update per version, cycling through W distinct positions. Give each update a new value so that no changed position returns to its base value. Since tau < W, each complete promotion cycle writes deltas of sizes 1, 2, ..., tau, followed by a new base. Let

```text
B = total updates,
c = floor(B / (tau+1)),
r = B mod (tau+1).
```

Including the initial base, exact counts are

```text
base nodes  = 1+c,
delta nodes = B-c,
packed value cells
  = (1+c) W + c tau(tau+1)/2 + r(r+1)/2,
fixed-capacity value cells
  = (1+c) W + (B-c) tau.
```

The packed formula sums every retained cumulative delta, rather than only the latest incoming update. The fixed formula reserves tau entries for each delta, even when fewer are used. Both omit indices, references, commitments, allocation and cache state. They count a single logical node's history, not a complete trie or log.

For long sequences, with W and tau fixed, the limiting value-cell costs per update are

```text
packed: W/(tau+1) + tau/2,
fixed:  W/(tau+1) + tau^2/(tau+1)
       = tau-1 + (W+1)/(tau+1).
```

Differentiating their continuous relaxations gives thresholds sqrt(2W)-1 and sqrt(W+1)-1 respectively. Thus the best asymptotic cost in this particular family and update pattern is Theta(sqrt(W)) value cells per retained version. Boundary choices, integer rounding and finite tails affect the exact minimum. This is not a universal authenticated-storage lower bound: sharing delta structure, allowing extra reads, changing the encoding, or exploiting a different update pattern changes the premises.

The [independent Rust archive model](../benchmarks/verkle-opening/examples/delta_archive.rs) reconstructs every version after all updates. It covers widths 4, 16, 64 and 256, valid thresholds drawn from 1, 3, 7, 10, 15, 31 and 63, and three update patterns. Its 63 cases reconstruct 27,999 versions and compare 5,871,816 value cells. All 9,312 intermediate closed-form checks pass. The model uses ordinary integers, not cryptographic commitments.

For W=256, tau=10 and B=1,024, the measured counters are:

| Update pattern | Bases | Deltas | Packed value cells | Fixed-capacity value cells |
|---|---:|---:|---:|---:|
| Distinct until promotion | 94 | 931 | 29,180 | 33,374 |
| Always the same position | 1 | 1,024 | 1,280 | 10,496 |
| Four updates per position | 26 | 999 | 12,215 | 16,646 |

All three patterns change one position per update. The cumulative set size, and not merely that per-update count, determines the delta payload. A base or delta needs at most two node loads in this model, but materializing it copies W values and applies its entries. Constant node-load count is not constant transferred words or scalar work when W varies.

## Interpreting the paper's estimate and actual source

Section 3's displayed aggregate estimate uses `floor(B*k/tau)*S_base + B*S_delta(k)`. Taking k as the number of incoming changed positions does not charge the cumulative delta sizes. An explicit calculation makes the discrepancy concrete without assuming a query workload.

Use the paper's illustrative 32-byte value format, a six-byte base reference and a one-byte index. Set W=256, tau=10, B=1,024, and use the distinct-position pattern above. Excluding the initial base consistently on both sides, the literal representation costs

```text
93*8192 + 931*6 + 5116*33 = 936270 bytes.
```

The displayed estimate with k=1 gives

```text
floor(1024/10)*8192 + 1024*(6+33) = 875520 bytes.
```

Thus that substitution does not upper-bound this fully retained cumulative representation. This is a counterexample to that cost interpretation, not a security finding or a refutation of the paper's measured database compression.

The inspected implementation's [inner delta layout](https://github.com/0xsoniclabs/carmen/blob/2ba5a275009662a54dd58472563faa4f3603ee03/rust/src/database/verkle/variants/managed/nodes/inner_delta.rs) uses a fixed array of ten indexed child identifiers, a base reference and a commitment on disk. Its cached representation also contains 256 child identifiers. Child identifiers are not the paper model's 32-byte value cells, and specialized base layouts introduce further differences. The numeric example above is therefore not Carmen's actual byte count. The fixed-capacity model exposes one relevant accounting distinction; measuring the database format would require the full representation and workload.

## Consequence for the general-log search

The useful result is a stricter comparison rule: charge a detached proof's fixed overhead, every retained cumulative version, public parameter material, and reconstruction work. A compressed archival database does not by itself provide an append-only prefix argument. Replacing its node commitment with another primitive still needs a joint security argument for arbitrary historical inclusion and consistency.

The experiment supplies no such argument. Hash-to-point generation, valid round trips and rejected altered values do not prove cryptographic binding or exclude implementation defects. The previous [recursive interval](RECURSIVE_HISTORY_RESEARCH.md) and [rational prefix](RATIONAL_FUNCTION_RESEARCH.md) obligations remain open. Any next wide-node or batch-composition proposal must account for statement/path authentication and width-dependent verification before using its short amortized proof as evidence of improvement.

The [evidence artifact](../benchmarks/verkle-opening-2026-09-10.json) records raw outputs, timings, source revisions, fingerprints and successful Rust 1.85, formatting and Clippy checks. The root ATS implementation is unchanged. The requested SOTA and rigorous complete-security objectives remain unmet.
