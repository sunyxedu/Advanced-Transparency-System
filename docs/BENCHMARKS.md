# Local measurements

These are single-run sanity measurements of this repository, recorded on 2026-09-09. **They do not establish a speedup over Merkle², AAD, or IRONDICT.** Those implementations were not timed, and the implemented backends provide different functionality.

Machine: Apple M4 Pro, 48 GiB RAM, macOS 26.6.2, `aarch64-apple-darwin`. Compiler: `rustc 1.98.1 (48a229cea 2026-09-01)`, release profile. [Raw measurements, source fingerprints, and methodology](../benchmarks/results-2026-09-09.json) preserve nanosecond values before rounding.

```sh
cargo run --locked --release --example scaling
cargo run --locked --release --features algebraic --example algebraic_scaling
```

## Ordered log

Each record is an eight-byte integer. Append time is the entire append loop divided by n; it excludes checkpoint publication. Inclusion is queried at `floor(n/3)`. Verification is averaged over 200 repetitions. Proof sizes below count sibling hashes only, excluding checkpoint, record, index, and framing.

| Records | Append, µs/record | Checkpoint, µs | Inclusion witness, bytes | Inclusion verification, µs | Cached hashes |
|---:|---:|---:|---:|---:|---:|
| 1,023 | 0.395 | 2.167 | 320 | 2.518 | 2,036 |
| 1,024 | 0.369 | 0.083 | 320 | 2.252 | 2,047 |
| 1,025 | 0.316 | 0.250 | 352 | 2.750 | 2,048 |
| 16,384 | 0.345 | Below timer resolution | 448 | 3.467 | 32,767 |
| 65,535 | 0.347 | 3.917 | 512 | 4.141 | 131,054 |
| 65,536 | 0.345 | 0.167 | 512 | 3.918 | 131,071 |

Perfect powers of two already have a cached root. Other sizes need peak folding, which explains why publication must be measured separately. A zero-duration sample in the raw data is a timer-resolution artifact, not zero computational cost. Single-operation checkpoint and proof-generation timings are especially noisy.

The raw output also includes consistency-proof hash bytes for `[floor(n/3), n)`, and the old fixed-chunk ATS membership bound `B + ceil(n/B) - 2`, with `B=ceil(sqrt(n))`. The latter is a **model calculation**, not a measurement of the original C++ program or an exact accounting of its migration protocol. At n=65,536 it is 510 hashes versus this positional proof's 16 hashes. This compares positional membership only.

## Complete-history dictionary

Keys and values are eight-byte integers. There are U=n/4 keys, each with four records. Lookup queries key zero and returns its complete history. Lookup verification is averaged over 20 repetitions; proof generation and audit verification are single samples. JSON sizes include records, metadata, and integer-array hash encoding, but exclude response wrappers and checkpoint files.

| Records | Distinct keys | Append, µs/record | Lookup JSON, bytes | Non-default siblings | Lookup verification, µs |
|---:|---:|---:|---:|---:|---:|
| 256 | 64 | 69.80 | 1,360 | 6 | 62.12 |
| 1,024 | 256 | 71.61 | 1,749 | 9 | 57.16 |
| 4,096 | 1,024 | 69.19 | 2,182 | 12 | 59.03 |

Verification expands all 256 sparse-tree levels, even with compressed proofs. The append measurements include canonical record encoding, the ordered log, history updates, map updates, and in-memory allocation. They are not directly comparable to the eight-byte raw-log operation above.

Each audit covers the final 16 records:

| Total records | Audit JSON, bytes | Audit generation, ms | Audit verification, ms |
|---:|---:|---:|---:|
| 256 | 19,878 | 18.04 | 1.831 |
| 1,024 | 24,478 | 72.02 | 1.890 |
| 4,096 | 28,688 | 283.42 | 1.897 |

Generation reconstructs the historical map from the journal, so its cost grows with the prefix despite a fixed audit interval. Verification processes only the supplied interval and old log frontier. Retaining historical authentication paths would change the storage tradeoff; it is not implemented. These explicit audits do not match AAD or IRONDICT's succinct auditing.

## KZG evaluation laboratory

Each vector is filled to capacity with eight-byte values. Setup uses public deterministic seed 42 for reproducibility and is **unsuitable for deployment**. Append is averaged over the full vector; verification is averaged over ten repetitions. Setup and proving each have one sample.

| Capacity N | Setup, ms | Append, µs/record | Opening generation, ms | Opening verification, ms | Witness, bytes | Public G1 points |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 9.75 | 104.30 | 1.684 | 1.160 | 48 | 128 |
| 256 | 38.76 | 93.83 | 4.224 | 1.172 | 48 | 512 |
| 1,024 | 147.00 | 93.11 | 12.462 | 1.154 | 48 | 2,048 |

The 48 bytes encode one G1 witness. Values, commitment, public parameters, and framing are additional. The public-point count includes both monomial and Lagrange bases; verifier metadata and G2 points are additional. The witness establishes one polynomial evaluation, without an append-only or complete-history proof.

The result illustrates a tradeoff: a short witness can coexist with substantial scalar-multiplication, pairing, preprocessing, and proving costs. It does not show that KZG improves this system's total workload cost.

## Limits of these measurements

There are no confidence intervals, repeated independent process runs, workload traces, large-capacity experiments, network costs, or measurements of durable storage. JSON serialization is outside timed proof generation and verification. Do not infer asymptotic bounds from these few samples; the operation analysis is in [PROTOCOL.md](PROTOCOL.md) and [ALGEBRAIC.md](ALGEBRAIC.md).

For a publishable comparison, implement aligned semantics and checkpoint schedules across systems, include setup and witness maintenance, vary query and update distributions, repeat measurements, and report memory and communication alongside time.
