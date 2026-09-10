# Integer commitment append arithmetic

This standalone Rust program measures the direct update equations

```text
C_(n+1) = C_n B_n^(v_n) mod M,
B_(n+1) = B_n^alpha mod M,
alpha = q^(7 log2 N).
```

It compares generating each next basis during append with using a previously computed basis table. The modulus is a deterministic odd 3072-bit arithmetic fixture, **not a certified RSA modulus**. There is no asserted security level, DewTwo protocol, opening proof, prefix verifier, or historical proof archive. The ATS library does not depend on this crate.

From the repository root:

```sh
env RUSTFLAGS='-C target-cpu=native' cargo build --locked --release --manifest-path benchmarks/integer-append/Cargo.toml
benchmarks/integer-append/target/release/ats-integer-append-screen 20 16 example-seed stream-first
cargo clippy --locked --manifest-path benchmarks/integer-append/Cargo.toml --all-targets -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/integer-append/Cargo.toml
```

Arguments are `LOG2_CAPACITY APPENDS SEED ORDER`. Capacity dimensions range from 4 to 24, append counts from 4 to 64 and cannot exceed capacity, and order is `stream-first` or `cached-first`. The [recorded experiment](../integer-append-2026-09-09.json) contains nine complete invocations, seeds, all timing samples, process resource reports, and source/lockfile/binary hashes. Three fresh processes per capacity dimension 4, 12, and 20 each perform 16 appends in both modes.

Every paired checkpoint must match. Three historical endpoints are also checked by separately constructing the whole encoded integer and evaluating `2^E mod M`. Both calculations use `num-bigint` 0.4.6; this is a different calculation path, not an independent arithmetic backend or security proof. Failed checks abort the process before it emits a result.

Prefix basis precomputation always runs before both append modes. It constructs only the measured prefix and its next basis. The JSON distinguishes that measured payload from a **calculated**, unallocated full-capacity table. The [research report](../../docs/INTEGER_COMMITMENT_SCREEN.md) explains timing boundaries, asymptotic costs, and the remaining protocol requirements.

## Streamed quotient example

The separate [quotient example](examples/streamed_quotient.rs) compares computing `u^floor(product(factors)/ell)` from a factor stream with first materializing the whole integer product. It implements an exact arithmetic recurrence relevant to the [binary-mask investigation](../../docs/MORPHIC_LOG_RESEARCH.md). It is not a morphic-accumulator implementation or a proof verifier.

```sh
cargo build --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example streamed_quotient
cargo test --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example streamed_quotient
benchmarks/integer-append/target/release/examples/streamed_quotient 256 1200 stream-first
```

Arguments are bit-position count, public integer seed, and `stream-first` or `materialized-first`. The runner chooses positions by a domain-separated seeded hash and generates their canonical binary-power representatives modulo a deterministic odd 3,072-bit fixture. Response arithmetic uses a different odd fixture and a fixed 255-bit challenge. No secure modulus generation, transcript challenge derivation, extraction, or range semantics are asserted.

Three pairs alternate method order. Every response must match the full-integer reference and satisfy a separately accumulated modular equation. Those checks, factor construction, and warm-up are excluded from query timing. Both methods receive the same retained factor vector, whose payload is reported. Streaming bounds the response state, not this runner's total memory; `/usr/bin/time -l` measures whole-process RSS including both methods and validation. The exhaustive test checks 9,372 small instances, including empty products and arithmetic boundary cases.

The [quotient measurement artifact](../streamed-quotient-2026-09-10.json) contains nine processes and all 27 paired samples for 64, 256, and 1,024 bit positions. Streaming was slower in every measured pair. See the binary-mask report for total timings, product sizes, memory accounting, and the unresolved log requirements. These runs use the plain release build command shown above, without the target-specific flags used by the earlier append experiment.

## Complement-table setup example

The [complement example](examples/mask_complements.rs) computes a full accumulator digest and every all-but-one-block digest. It compares retaining a balanced product tree with recomputing child products and releasing them before recursion. The [analysis](../../docs/PARAMETER_AUTHENTICATION_RESEARCH.md) proves identical group arithmetic and a linear bound on explicit product workspace for the latter, with additional integer multiplication work.

```sh
cargo build --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example mask_complements
cargo test --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example mask_complements
benchmarks/integer-append/target/release/examples/mask_complements 32 1 1300 retained
benchmarks/integer-append/target/release/examples/mask_complements 32 1 1300 recomputed
```

Arguments are block count, bits per block, public integer seed, and method. Each process executes only one method, allowing separate whole-process RSS reports. It performs three complete table generations; validates all complement equations and three direct complement products; and emits a canonical whole-table hash for comparison across methods. Fixture generation, warm-up, validation, and output hashing are outside setup timing. The exhaustive test checks 8,190 small cases against direct omitted-factor products.

The product-payload counter measures mathematical bit lengths in explicit wrappers, including leaf copies and multiplication results. It excludes inputs, group elements, allocator overhead, limb capacity, and arithmetic internals. It must not be read as a physical heap measurement. The fixture moduli are uncertified, and the example implements no authenticated parameter setup, extractor, range argument, or log query verifier.

The [recorded complement experiment](../mask-complements-2026-09-10.json) includes 18 processes, all 54 timing samples, and 27 matching cross-method table-hash pairs for 8, 32, and 128 one-bit blocks. Recomputing reduces peak explicit product payload by approximately 2, 3, and 4 times, respectively. Timing differences are small and mixed; the report keeps whole-process RSS separate from the product-payload counter.

## Historical dual-number example

The [historical example](examples/dual_number_history.rs) studies the Catalano–Fiore commitment family through integer products and their first derivatives. It maintains the two-element root and a completed-interval index, generates historical point openings, and checks honest prefix and opening transport. The [analysis](../../docs/DUAL_NUMBER_HISTORY_RESEARCH.md) gives a conditional prefix-security argument and charges the growing integer exponents explicitly.

```sh
cargo build --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example dual_number_history
cargo test --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example dual_number_history
benchmarks/integer-append/target/release/examples/dual_number_history 256 1400
```

Arguments are power-of-two capacity and public seed. The [artifact](../dual-number-history-2026-09-10.json) contains nine processes and 81 paired queries at capacities 16, 64, and 256. Indexed and directly reconstructed integer pairs and group openings agree exactly. The finite test enumerates 341 small histories, including 13,767 historical prefix comparisons and 17,484 transported openings.

The benchmark uses uncertified odd factors and modulus. It implements arithmetic equations, not a secure hash-to-prime setup or a succinct prefix proof. Root and integer-index appends are charged together. Point timings include integer reconstruction and group exponentiation; fixture generation, validation, and point-equation checking are separate. The integer cache has growing bit lengths, so its short query paths do not yield logarithmic group work or linear total cache space.

## Joint prefix transcript example

The [joint prefix example](examples/joint_prefix.rs) compares direct integer construction with two-pass streaming arithmetic for a shared-witness prefix transcript. Its [analysis](../../docs/JOINT_PREFIX_RESEARCH.md) gives the three equations, a conditional scalar-coordinate extraction reduction, and the exact quotient-and-carry recurrence.

```sh
cargo build --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example joint_prefix
cargo test --locked --release --manifest-path benchmarks/integer-append/Cargo.toml --example joint_prefix
benchmarks/integer-append/target/release/examples/joint_prefix 128 1500
```

Arguments are power-of-two capacity and public seed. The exhaustive test checks 55,068 historical prefix cases using independent cofactor arithmetic. The [measurement artifact](../joint-prefix-2026-09-10.json) includes nine successful processes and 81 matching paired transcripts at capacities 8, 32 and 128. Streaming is slower in every measured pair. Both methods include first-message and response construction; equation checks are timed separately.

The fixture bases and challenge are fixed, while modulus and factors are uncertified. This implements honest arithmetic, not secure setup, Fiat–Shamir, extraction or a wire verifier. The bounded streaming response state excludes retained inputs, roots, parameters and arithmetic temporaries. Whole-process RSS includes both algorithms and validation. No improvement over a general transparency-log baseline is established.
