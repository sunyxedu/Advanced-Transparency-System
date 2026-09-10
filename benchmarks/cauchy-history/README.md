# Offline historical KZG query screen

This standalone Rust harness implements a divide-and-conquer history scheduler using the authors' unmodified [Cauchyproofs library](https://github.com/zhtluo/buvc-rs/tree/a1d73baaccc3c8cdc9898317bde29fd421ed61ca). It is an implementation of prior-art scheduling, not a new commitment, an online log, or an end-to-end SOTA result. See [the cost analysis](../../docs/CAUCHY_HISTORY_RESEARCH.md).

The [recorded experiment](../cauchy-history-2026-09-10.json) contains 18 processes and all 54 paired samples at capacities 64, 256, and 1,024, with either one or 64 historical queries. All 1,755 proof pairs agreed and passed the historical pairing checks. Batch scheduling was slower than replay in every measured pair. The cost analysis reports the timing summaries, variation, and complete fixture accounting; these measurements do not reproduce the paper's bulk-update workload.

The upstream checkout is pinned to `a1d73baaccc3c8cdc9898317bde29fd421ed61ca`. Its `LICENSE` contains GNU AGPL version 3. It remains a separate checkout and is not an ATS core dependency. The harness uses the upstream Rust/arkworks 0.4 arithmetic; no C++ implementation is used.

From the repository root, prepare the dependency if it is not already present:

```sh
git clone https://github.com/zhtluo/buvc-rs.git tmp/third-party/buvc-rs
git -C tmp/third-party/buvc-rs checkout --detach a1d73baaccc3c8cdc9898317bde29fd421ed61ca
cargo build --locked --release --manifest-path benchmarks/cauchy-history/Cargo.toml
cargo test --locked --release --manifest-path benchmarks/cauchy-history/Cargo.toml
```

Run one process:

```sh
benchmarks/cauchy-history/target/release/ats-cauchy-history-screen 8 64 1000 batch-first
```

Arguments are log2 capacity, number of queries, public fixture seed, and `batch-first` or `replay-first`. Capacity ranges from 8 through 4,096; the query count ranges from one through capacity. Every position receives one append, and every requested position is below its requested historical size. A single query targets the halfway checkpoint. Larger query sets span the entire history and cycle through first, middle, last, and other deterministic positions.

Each process alternates the two methods across three paired samples and fixes Rayon to one thread. Both receive the same complete event list and begin with zero-vector proofs. The replay method applies every preceding update separately to each requested proof. The batched method routes contributions through the divide-and-conquer schedule, combining repeated update indices and sharing contributions among repeated query indices. It prunes subproblems containing no updates or no queries.

All query output vectors must agree exactly. Every result is checked with the upstream pairing equation at its historical root. A separate test checks 99 historical queries against independent arkworks interpolation and synthetic polynomial division, including replacements, cancellation, repeated queries, and zero updates. These are arithmetic conformance checks with a deterministic setup fixture, not evidence of secure ceremony generation or a complete protocol audit.

Timed query work includes validation, scheduling, arithmetic, and output allocation. Setup, context construction, event generation, root fixtures, warm-up, output comparisons, and pairing checks are outside that timing. Serialized parameter/context sizes and root/output fixtures are reported separately. They exclude projective-coordinate expansion, allocator metadata, and temporary polynomial storage. A surrounding `/usr/bin/time -l` invocation records whole-process RSS.

The runner also retains the full-vector rebuild result used to check the final checkpoint, including N unused proof points. Neither query method reads that proof vector. Its nominal compressed payload is another 48N bytes, and it contributes to whole-process RSS together with the N checkpoint fixtures, both query-result vectors, the input values, and scheduling/validation temporaries.

The complete query list must be supplied before execution. No online historical archive, prefix-consistency proof, record service, or authenticated checkpoint wire format is implemented by this screen.
