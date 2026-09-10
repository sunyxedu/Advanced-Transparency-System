# Recursive compiler feasibility screen

This standalone Rust crate measures the cost of concrete ingredients for the [historical interval proposal](../../docs/RECURSIVE_HISTORY_RESEARCH.md). It is not a PCD implementation, a transparency-log backend or a security-audited verifier.

`constraints` generates valid one-input Groth16 proof fixtures, then synthesizes their checked verifier circuits in both directions of the MNT4-753/MNT6-753 cycle. It measures a constant prepared key, a witness key with one predecessor, and a shared witness key with two predecessors. Inputs have 256 witness bits; each standard proof/key allocation retains its subgroup checks. Key and message binding, the log predicate and full recursive setup are not included in these verifier-only circuits. No application statement is authenticated by the circuit in isolation.

The leaf circuit checks the exact tagged SHA-256 step from the Rust interval model, with context, start, end and two roots bound to eight public field elements. The record digest is a private 32-byte witness. Canonical bit packing and a checked 64-bit increment prevent modular counter wrap. `leaf-bls` and `leaf-mnt4` generate and verify real Groth16 proofs of this leaf relation. Neither proves a recursive join or historical query.

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml -- constraints 1900
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml -- leaf-bls 1900
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml -- leaf-mnt4 1900
cargo clippy --locked --all-targets --manifest-path benchmarks/recursive-compiler/Cargo.toml -- -D warnings
cargo +1.85.0 check --locked --all-targets --manifest-path benchmarks/recursive-compiler/Cargo.toml
```

Run from the repository root. Output is JSON Lines. The optional seed is a public, reproducible fixture seed used for both setup and proof generation; these fixture keys must not be used as deployment parameters. Proof verification measurements include validated compressed deserialization and use an already prepared, pinned key. Serialization, key preparation, network input and a complete log service are not included in that measurement.

The manifest pins arkworks 0.5 dependencies and disables their parallel features. The lockfile contains 78 external packages plus this crate, including older compatible `enum-ordinalize` versions for Rust 1.85. The root ATS manifest and lockfile are unchanged. [Source and measured results](../../docs/RECURSIVE_COMPILER_SCREEN.md) account for constraints, supported FFT domains, setup, key payloads, real proof costs and process memory separately.

## Cached opening aggregation examples

Two independent examples reuse these dependencies for the [cached KZG study](../../docs/CACHED_OPENING_AGGREGATION.md). They do not invoke Groth16 or recursion.

```sh
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example aggregation_residual
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example cached_openings -- 2200
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example cached_openings
```

`aggregation_residual` exhausts a small-field polynomial model of the conditional soundness calculation. `cached_openings` measures two public-coin prover messages derived from cached ordinary witnesses and compares them with a coefficient-based control. Checked decoding, full claim payloads, separate ordinary-opening batch verification, setup and cache-creation costs are recorded. Verifier challenges use fresh OS randomness; the setup and polynomial fixture seed is public and unsuitable for deployment. Neither example implements Fiat–Shamir, a network interaction, or a historical transparency log. Results are retained in the [evidence artifact](../cached-openings-2026-09-10.json).

Two subsequent examples examine [detached transcripts](../../docs/DETACHED_OPENING_AGGREGATION.md) and [higher-degree divisors](../../docs/DIVISOR_AGGREGATION.md):

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_openings
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_openings -- 2300
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example divisor_aggregation
cargo clippy --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_openings --example divisor_aggregation -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_openings --example divisor_aggregation
```

`detached_openings` binds the full ordered statement, degree, verifier key, application context and first prover message into two SHA-256 challenge domains. Canonical field rejection uses bounded counters. Its conditional argument requires algebraic representations at hash-query time and a classical random oracle; it is not a standard-model theorem. Both prover timers include statement decoding, transcript hashes and proof encoding. The separate public-seed setup remains unsuitable for deployment.

`divisor_aggregation` checks polynomial identities and divided-difference span ranks over F_17. It does not implement a cryptographic prefix verifier. Both examples preserve the earlier experiment's source, reuse the locked dependencies and remain outside ATS. The [joint evidence artifact](../detached-openings-2026-09-10.json) contains all raw detached transcripts, independent challenge reconstruction and finite-model output.

## Reusing historical prefix witnesses

The [Newton-cache follow-up](../../docs/NEWTON_PREFIX_AGGREGATION.md) computes the higher-degree aggregate from existing prefix witnesses at smaller historical lengths. It uses no additional shifted-witness table. The experiment retains an independent coefficient control and a separate-proof baseline with a pinned divisor table. Query work still grows with prefix length, and the measured local totals favor separate proofs.

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example newton_prefix
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example newton_prefix -- 2400
cargo clippy --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example newton_prefix -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example newton_prefix
```

`newton_prefix` measures complete local prefix histories at widths 16 and 64, with early, middle, late and adjacent historical endpoint pairs. Challenges use fresh OS randomness in the public-coin order. The stored-transcript predicate does not establish their origin, and there is no detached prefix format or full log-path verifier. Setup uses public fixture seeds and is unsuitable for deployment. Its [evidence artifact](../newton-prefix-2026-09-10.json) records all three processes and both parameter and history costs.

## Fixed-cache coverage diagnostic

The [symbolic input-count study](../../docs/LINEAR_CACHE_COVERAGE.md) checks Vandermonde independence and a cell-sampling bound for fixed polynomial representations. It includes a rank-three table with one-input queries, and uses exact integers for the BLS12-381 field-size inequalities. This is a mathematical diagnostic, with no cryptographic verifier or performance result.

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example linear_cache_coverage
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example linear_cache_coverage
cargo clippy --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example linear_cache_coverage -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example linear_cache_coverage
```

The [evidence artifact](../linear-cache-coverage-2026-09-10.json) retains the deterministic output, exact bound certificates, source fingerprints and validation scope. No dependency was added.

## Deferred witness maintenance

The [one-delta construction study](../../docs/DEFERRED_WITNESS_RESEARCH.md) spreads a local node's witness updates over bounded column services. It publishes commitments immediately and answers unfinished historical entries with one linear correction. Its eager control uses batch normalization; pending queries, completed rows and independent coefficient controls must all agree. This changes local arithmetic scheduling and is not a full forest integration or SOTA benchmark.

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example deferred_witnesses
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example deferred_witnesses -- 2500
cargo clippy --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example deferred_witnesses -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example deferred_witnesses
```

The [evidence artifact](../deferred-witnesses-2026-09-10.json) retains all three final processes and timing boundaries. Its public-seed setup is unsuitable for deployment. The root library and existing experiments remain unchanged.

## Geometric prefix checks

The [geometric-series study](../../docs/GEOMETRIC_PREFIX_RESEARCH.md) derives a one-point interactive prefix response under the punctured-power assumption. Interpolating accepted responses gives a local disagreement reduction with classical rewinding and no AGM restriction. The complete statement must be fixed before the verifier's challenge; this does not establish a detached transform or a full log protocol.

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example geometric_prefix
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example geometric_prefix -- 2700
cargo clippy --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example geometric_prefix -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example geometric_prefix
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example geometric_prefix_model
```

The Rust experiment retains complete local ordinary histories, a monomial-prefix comparison cache and raw values for an independent coefficient calculation. It checks interpolation directly on group responses and measures both pairing forms. Its historical prover still does O(m) work for a prefix of length m, and the monomial comparison has a different security-model restriction. Public-seed setup is insecure. The [evidence artifact](../geometric-prefix-2026-09-10.json) records the three sequential processes and complete cost boundaries. No dependency or root-library backend is added.

## Detached geometric prefix checks

The [detached follow-up](../../docs/DETACHED_GEOMETRIC_PREFIX.md) specifies complete parameter and statement encodings, a single SHA-512 challenge and a classical raw-oracle reduction without AGM. It treats unqueried transcripts, biased field reduction and repeated challenges explicitly. This remains a local field-valued relation with an O(m) historical prover, not a new log backend.

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_prefix --example detached_geometric_model
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_prefix -- 2800
cargo run --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_model
```

The [evidence artifact](../detached-geometric-prefix-2026-09-10.json) retains all three measured processes and complete key/statement/proof encodings. The [collector](collect_detached_geometric.py) independently replays all 72 hashes and field reductions; the research note gives complete reproduction commands and timing boundaries. Public-seed setup is insecure. No root-library code or dependency changes.
