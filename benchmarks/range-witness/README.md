# Rust range-witness arithmetic screen

This standalone crate compares two exact implementations of greedy sum-of-squares decomposition: a recursive Zimmermann square root with remainder and the pinned `num-bigint` Newton square root. It implements witness arithmetic only. It contains no range proof, commitment, or log verifier.

The [research note](../../docs/RANGE_WITNESS_RESEARCH.md) derives the precision and storage bounds, attributes the existing algorithm, and explains the security and cost limits. The [recorded experiment](../range-witness-2026-09-09.json) contains all 36 paired samples, environment details, and source/binary hashes.

```sh
cargo build --locked --release --manifest-path benchmarks/range-witness/Cargo.toml
benchmarks/range-witness/target/release/ats-range-witness-screen 1048576 700 recursive-first
cargo test --locked --manifest-path benchmarks/range-witness/Cargo.toml
cargo +1.85 test --locked --manifest-path benchmarks/range-witness/Cargo.toml
cargo clippy --locked --manifest-path benchmarks/range-witness/Cargo.toml --all-targets -- -D warnings
```

The binary takes `BITS SEED ORDER`, where `BITS` lies in 256..=1048576 and `ORDER` is `recursive-first` or `newton-first`. Each process warms both methods and measures three paired inputs using adjacent public seeds. Order alternates between samples. Every pair must produce identical root vectors and an exact sum of squares before the JSON result is printed.

The recorded repetitions use seeds 700, 710, and 720 at 1,024, 16,384, 262,144, and 1,048,576 bits. Repetition 1 visits the sizes in reverse order. The initial order is recursive-first when `repeat + bit_length(BITS)` is even and newton-first otherwise. `/usr/bin/time -l` supplies whole-process peak RSS on macOS; the artifact lists every binary invocation. RSS includes both algorithms and validation.

All implementation code is Rust. The root ATS package does not depend on this crate. `num-bigint` 0.4.6 and `num-integer` 0.1.46 are pinned, and the lockfile records the remaining dependency versions. This crate does not claim constant-time execution or formally verified Rust arithmetic.
