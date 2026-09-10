# Verkle opening and historical delta screen

This standalone Rust crate measures the compressed IPA multiproof primitive pinned by the inspected Carmen implementation. It also checks an independent persistent delta-node accounting model. Neither executable implements a complete trie proof, a transparency log, or a prefix-consistency argument.

Run from the repository root:

```sh
cargo build --locked --release --bins --examples --manifest-path benchmarks/verkle-opening/Cargo.toml
RAYON_NUM_THREADS=1 benchmarks/verkle-opening/target/release/ats-verkle-opening-screen 2100
benchmarks/verkle-opening/target/release/examples/delta_archive
cargo fmt --manifest-path benchmarks/verkle-opening/Cargo.toml -- --check
cargo clippy --locked --all-targets --manifest-path benchmarks/verkle-opening/Cargo.toml -- -D warnings
cargo +1.85.0 check --locked --all-targets --manifest-path benchmarks/verkle-opening/Cargo.toml
```

Both executables emit JSON. The optional opening seed selects public test polynomials. The measured runs use seeds 2100–2102 in separate sequential processes, with three repetitions for each batch of 1, 8 and 64 independent width-256 commitments. The batch order reverses for odd seeds. This gives nine distinct fixtures and 27 proof computations.

Opening timing includes the public-CRS and query clones required by the upstream API. Polynomial generation, initial commitments and serialization are outside that timer. Verification timing includes validated compressed decoding, using existing public parameters. Every repetition also rejects a changed claimed value outside the timed interval. The fixed-format decoder is a benchmark helper, not a production input API.

Public CRS generation and scalar weight preprocessing are measured separately. The harness derives generators using the upstream fixed hash-to-point seed and checks equality with its embedded CRS. This public seed is not a hidden discrete-log trapdoor. The measurement regenerates those parameters; it does not reproduce Carmen's initialization or optimized database committer.

The delta example retains every historical node, and reconstructs every old version after all updates. Its counters distinguish packed entries from a fixed-capacity delta format. Payload cells omit indices, base references, commitments, allocation and cache state. It measures neither cryptographic proofs nor database performance.

The manifest pins the upstream Rust revision `c2016b76d2c309938474c3862d1c17b595d67b63`; the lockfile includes 66 external packages. Upstream parallel features remain enabled, with the measured Rayon pool fixed to one thread. The root ATS manifests and dependencies are unchanged. See the [analysis](../../docs/VERKLE_HISTORY_RESEARCH.md) and [recorded evidence](../verkle-opening-2026-09-10.json) for results, exact costs, source provenance and limitations.
