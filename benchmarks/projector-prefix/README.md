# Polynomial-projector prefix screen

This standalone Rust experiment derives prefix certificates from additive hSVC point proofs, maintains them through dense updates, and retains every historical version. See the [analysis](../../docs/PROJECTOR_PREFIX_RESEARCH.md) for the polynomial relation, explicit security-model assumptions and complete time/space accounting.

The dependency is Matteo Campanelli's MIT-licensed [linear-time-svc](https://github.com/matteocam/linear-time-svc/tree/ff90ecce2d79ed1fcbc4573eabd0d30030da0753), pinned to that revision. Its source is unmodified. Parallel features are disabled. The lockfile pins the remaining dependencies; the ATS library has no dependency on this screen.

```sh
cargo test --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --lib
cargo clippy --locked --manifest-path benchmarks/projector-prefix/Cargo.toml --all-targets -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/projector-prefix/Cargo.toml --all-targets
cargo build --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml
/usr/bin/time -l benchmarks/projector-prefix/target/release/ats-projector-prefix-screen 256 1600
```

Arguments are power-of-two capacity and public fixture seed. Every append includes root calculation, all-capacity point-proof updates, prefix-sum rebuilding and copying the full historical cache. Two historical endpoints are compared against the upstream FFT all-proof algorithm. Prefix certificates are also checked against independent schoolbook polynomial multiplication and exact division. The exhaustive small-history test checks 240 prefix and 160 point equations, cache equality, and 1,920 polynomial remainder cases.

Eight prefix queries compare a stored proof lookup with summing the same already-preprocessed point proofs. Each has three alternating batches of 64 warm-cache operations. Equation checking is timed separately. This measures local proof access and aggregation, not network latency or an end-to-end comparison with another log. Setup, input generation and independent validation are outside the append/query timings.

The [artifact](../projector-prefix-2026-09-10.json) records nine successful processes, seeds 1600–1602, 1,008 appends and 216 paired query batches for capacities 16, 64 and 256. It includes raw reports, source/build fingerprints and the upstream revision. The historical cache is quadratic and dense append work is linear in capacity. Short proofs and cheap lookups do not establish SOTA superiority.

The setup intentionally uses a public-seed trapdoor fixture from the upstream benchmark code. The retained prover object contains public group material, but this is not a ceremony or verified secret erasure. The equations have no untrusted decoding, log context, authentication, or capacity-transition interface. The research argument is conditional on an explicit algebraic model and power-SRS secret-recovery assumption; no production security level is claimed.

Payload counts use compressed group encodings, not Rust allocation sizes. Whole-process RSS additionally includes all historical caches, the active cache, roots, input values, setup generation, reference rebuilding and validation.

## Immutable sparse-block follow-up

The separate `sparse_blocks` example replaces historical proof tables with completed coset polynomials. Its [derivation and accounting](../../docs/SPARSE_BLOCK_PROJECTORS.md) cover both arbitrary historical points and prefixes. It retains N(log2 N+1) field coefficients, N+1 roots, and N(3 log2 N+1) additional public G1 bases. A query still requires a linear-size MSM. The original dense benchmark source and its artifact remain unchanged.

```sh
cargo test --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example sparse_blocks
cargo build --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example sparse_blocks
/usr/bin/time -l benchmarks/projector-prefix/target/release/examples/sparse_blocks 512 1700
```

The example accepts a power-of-two capacity from 8 through 2048 and a public fixture seed. The test checks 108 public bases and 481 historical point/prefix cases against independent polynomials. Nine prefix and nine point queries per process each have three rotated comparison rounds. Prefix references include both query-specific coefficient FFT/MSM and complete FK reconstruction; point references use coefficient division/MSM. The [measurement artifact](../sparse-blocks-2026-09-10.json) contains nine processes, 2,016 appends and 486 comparison rounds. Setup, retained parameters, roots, field archive and whole-process RSS are charged. Its mixed query results do not establish the requested SOTA improvement or production security.

The `public_cauchy` example adds a stronger control using only the original linear-size group key and two scalar tables. It matches the blocks' n+m prefix and n+1 point MSM input counts without their coefficient archive or group bases. Its [separate artifact](../public-cauchy-2026-09-10.json) contains nine processes and 486 paired comparisons. This greatly narrows the older-endpoint advantage over capacity-sized coefficient computation. See the analysis for the exact identity, full costs and unfavorable observations.

```sh
cargo test --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example public_cauchy
cargo build --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example public_cauchy
/usr/bin/time -l benchmarks/projector-prefix/target/release/examples/public_cauchy 512 1700
```

The `projector_composition` example is a scalar-only diagnostic for the [historical composition analysis](../../docs/HISTORICAL_COMPOSITION_RESEARCH.md). It checks 72,960 composition identities, 29,232 direct quotient identities and 1,188 strict-mask rank separations under both domain orderings. The [artifact](../projector-composition-2026-09-10.json) includes source/build hashes and every capacity's counts. Its temporary polynomial tables are small reference fixtures; this example supplies no group prover or performance improvement.

```sh
cargo test --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example projector_composition
cargo build --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example projector_composition
benchmarks/projector-prefix/target/release/examples/projector_composition
```

The `rational_prefix` example checks the [partial-fraction prefix derivation](../../docs/RATIONAL_FUNCTION_RESEARCH.md) using independent polynomial division. Its 6,768 cases cover zero padding, the equivalent projector condition, simple/double-pole decomposition and public correction products; 28 FFT basis-vector checks connect the formula to the existing Cauchy kernel. The [evidence artifact](../rational-prefix-model-2026-09-10.json) records its output and validation. It implements no group protocol or performance benchmark.

```sh
cargo run --locked --release --manifest-path benchmarks/projector-prefix/Cargo.toml --example rational_prefix
```
