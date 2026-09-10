# Advanced Transparency System — Rust research edition

A Rust research project targeting general transparency logs, including certificate-transparency workloads with arbitrary query frequency and historical queries. The original C++ files are preserved unchanged in `legacy/`. All active builds, examples, and verifiers use Rust, without OpenSSL.

**This rewrite does not establish a new state of the art and has not received an independent security audit or machine-checked security proof.** The default implementation is a baseline built from standard hash commitments. Its security argument assumes collision-resistant hashing, correct implementation, and authenticated, audited checkpoints. It does not promise unconditional security.

Start with [the two research scenarios and current key-query guarantees](docs/SCENARIOS.md): positional logs and key transparency have separate completion requirements.

Read:

1. [General-log objective and current candidate analysis](docs/GENERAL_LOG_RESEARCH.md)
2. [Paper review, current literature, and mathematical research assessment](docs/RESEARCH.md)
3. [Protocol, exact costs, and integration boundaries](docs/PROTOCOL.md)
4. [Security definitions and conditional proof sketches](docs/SECURITY.md)
5. [KZG laboratory and its unresolved protocol requirements](docs/ALGEBRAIC.md)
6. [Baseline measurements](docs/BENCHMARKS.md) and [general-log candidate measurements](docs/GENERAL_LOG_BENCHMARKS.md)
7. [Time/space assessment and the linear-cache schedule](docs/SPACE_TIME_RESEARCH.md)
8. [Comparison requirements, counting limits, and scoped lower bounds](docs/FRONTIER_RESEARCH.md)
9. [Completed-child forest: amortized append and historical proof analysis](docs/FOREST_RESEARCH.md)
10. [Coefficient alternative: setup-composition and prefix counterexamples](docs/COEFFICIENT_RESEARCH.md)
11. [Published belt comparator: historical proofs, security argument, and complete costs](docs/BELT_REFERENCE.md)
12. [Coefficient prefix: explicit algebraic-model reduction and local cost screen](docs/COEFFICIENT_PREFIX.md)
13. [Code-based commitments: update-density argument and upstream WHIR measurements](docs/CODE_COMMITMENT_RESEARCH.md)
14. [Lattice commitments: telescoping updates, digit carries, and parameter accounting](docs/LATTICE_RESEARCH.md)
15. [RoKoko arithmetic: incremental recursive commitment implementation and measurements](docs/ROKOKO_UPDATE_SCREEN.md)
16. [Prefix agreement: authenticated field functionals](docs/PREFIX_FUNCTIONALS.md) and [the exact integer denominator criterion](docs/INTEGER_PREFIX_RELATION.md)
17. [Integer commitment arithmetic: append measurements](docs/INTEGER_COMMITMENT_SCREEN.md), [exact extraction requirements](docs/INTEGER_ARGUMENT_REQUIREMENTS.md), and [a sharp positional digit criterion](docs/INTEGER_DIGIT_RELATION.md)
18. [Bounded rational lifts: prefix soundness, parameter calculation, and positional compatibility](docs/RATIONAL_PREFIX_RELATION.md)
19. [Coefficient windows: a shared algebraic interpretation for inclusion, consistency, and checkpoint extents](docs/COEFFICIENT_WINDOWS.md)
20. [Range witnesses: shrinking-precision bounds and a paired Rust square-root experiment](docs/RANGE_WITNESS_RESEARCH.md)
21. [Proof updates: scoped lower bounds, shared-state diagnostic, Rarus, and HLE-DVC](docs/PROOF_UPDATE_RESEARCH.md)
22. [Cauchyproofs: offline historical queries, snapshot costs, and polynomial-preprocessing requirements](docs/CAUCHY_HISTORY_RESEARCH.md)
23. [Morphic-accumulator investigation: binary masks, conditional extraction, and streamed quotient arithmetic](docs/MORPHIC_LOG_RESEARCH.md)
24. [Static parameters: lookup correctness, proof-system scope, and complement-table workspace](docs/PARAMETER_AUTHENTICATION_RESEARCH.md)
25. [Historical integer commitments: dual-number summaries, conditional prefix transport, and measured exponent costs](docs/DUAL_NUMBER_HISTORY_RESEARCH.md)
26. [Shared-witness prefix arguments: extraction obligations and two-pass Rust arithmetic](docs/JOINT_PREFIX_RESEARCH.md)
27. [Polynomial-projector prefixes: explicit algebraic-model argument and charged historical caches](docs/PROJECTOR_PREFIX_RESEARCH.md)
28. [Shared coset blocks and public Cauchy controls: historical derivations and measured tradeoffs](docs/SPARSE_BLOCK_PROJECTORS.md)
29. [Historical certificate composition: exact identity, restricted recombination theorem, and primary-source interface review](docs/HISTORICAL_COMPOSITION_RESEARCH.md)
30. [Recursive historical intervals: conditional trace-extraction reduction, complete costs, and executable Rust relation model](docs/RECURSIVE_HISTORY_RESEARCH.md)
31. [Recursive compiler feasibility: actual verifier constraints, mixed-radix domains, and measured Groth16 leaf proofs](docs/RECURSIVE_COMPILER_SCREEN.md)
32. [Partial-fraction prefix relations: padding, polynomial equivalence, and public Cauchy products](docs/RATIONAL_FUNCTION_RESEARCH.md)
33. [Verkle opening measurements and exact cumulative-delta archive costs](docs/VERKLE_HISTORY_RESEARCH.md)
34. [Cached KZG aggregation: conditional public-coin soundness and measured prover savings](docs/CACHED_OPENING_AGGREGATION.md)
35. [Detached cached KZG aggregation: hash-query soundness conditions and Rust measurements](docs/DETACHED_OPENING_AGGREGATION.md)
36. [Higher-degree prefix aggregation: generalized identity, shifted-cache cost, and span limits](docs/DIVISOR_AGGREGATION.md)
37. [Newton prefix aggregation: reusing the existing historical cache and measuring the remaining query cost](docs/NEWTON_PREFIX_AGGREGATION.md)
38. [Fixed group-cache evaluation: Vandermonde coverage, exact input bounds, and their model limits](docs/LINEAR_CACHE_COVERAGE.md)
39. [Deferred witness maintenance: one-delta historical queries, service deadlines, and the measured tradeoff](docs/DEFERRED_WITNESS_RESEARCH.md)
40. [Complete deferred forest: deadline scheduling, arbitrary historical conformance, and matched log measurements](docs/DEFERRED_FOREST_RESEARCH.md)
41. [Geometric prefix checks: interpolation extraction without AGM, interactive scope, and measured prover costs](docs/GEOMETRIC_PREFIX_RESEARCH.md)
42. [Detached geometric prefixes: exact raw-query reduction without AGM, canonical transcripts, and Rust measurements](docs/DETACHED_GEOMETRIC_PREFIX.md)

## Implemented

- Ordered log: positional inclusion, historical checkpoints, and compact-range prefix consistency.
- Dictionary: complete ordered histories, authenticated absence, latest-by-key and suffix absence at audited checkpoints. Latest queries verify only the final history link. Compressed internal storage uses one sparse Merkle leaf per distinct key.
- Auditing: verifies each history-chain update against the same record appended to the ordered log. `Auditor` advances its state only after successful verification.
- Detached verifiers, a JSONL command-line runner, regression tests, Rust CI, and reproducible experiments.
- Optional KZG laboratory: single evaluation openings for a fixed-capacity vector, with a 48-byte witness. **It does not prove append-only evolution and is not a dictionary backend.**
- General-log candidate: an increasing-arity KZG hierarchy with historical inclusion and prefix consistency. Its fixed-capacity costs and security obligations are documented in [the continuing analysis](docs/GENERAL_LOG_RESEARCH.md); it is not an established SOTA result.
- Completed-child forest candidate: updates only carry levels, retains triangular witness histories, and proves arbitrary historical inclusion and consistency. Its summable schedule has constant amortized append work; [the full cost and security assessment](docs/FOREST_RESEARCH.md) keeps setup and worst-case costs explicit.
- Optional deferred forest: publishes identical checkpoints while servicing witness rows over later appends. Historical queries remain available through one-delta corrections, including when appends stop. [The integrated analysis](docs/DEFERRED_FOREST_RESEARCH.md) separates its O(h) worst arithmetic bound from allocation costs and measures the query penalty.
- Optional [compact public prefix tables](docs/COMPACT_PREFIX_TABLES.md): retain 2B-1 points per width instead of B(B+1)/2. Deferred column preparation preserves the forest's historical proof bounds with extra append arithmetic. The total linear parameter bound requires ordinary-update precomputation to be disabled.
- Experimental parameter derivation: validates public monomial powers and derives node tables without trapdoors. Ceremony authentication and provenance remain external requirements.
- Optional public update precomputation: trades extra prover parameter storage for faster appends, preserving the same checkpoints, proofs, and verifier. [The paired measurements](docs/GENERAL_LOG_BENCHMARKS.md#optional-public-update-precomputation) account for setup separately.
- Optional batched verification for the shared-key log candidate, using fresh private verifier randomness. It keeps all original proof elements and documents its additional error bound.
- A benchmark-only implementation of the published Merkle Mountain Belt topology, including arbitrary historical inclusion and consistency proofs with detached verification. Independent root reconstruction and exhaustive small-history tests check the reference. It is prior art; its short proofs still incur O(log n) metadata work in this implementation.
- A coefficient-prefix arithmetic screen with checked punctured powers and independent polynomial tests. Its prefix argument adds an Algebraic Group Model restriction; it is not a log backend or a replacement for the current KZG security argument.
- A code-based commitment study with finite Rust checks of update density and a pinned upstream WHIR static benchmark. It distinguishes changed scalar cells from changed matrix rows and does not add a PCS backend to the library.
- A lattice update study and standalone Rust RoKoko arithmetic harness. Exact digit differences maintain a basic matrix commitment and two recursive layers; full-state comparisons and measurements cover 1,152 replacements. The harness supplies no secure parameter selection, opening verifier, or historical log service.

## Run

```sh
cargo test --locked --all-features
cargo run --locked -- replay examples/demo.jsonl
cargo run --locked --release --example scaling
cargo run --locked --release --example latest_queries -- 2900
cargo run --locked --release --features algebraic --example algebraic
cargo run --locked --release --features algebraic --example algebraic_scaling
cargo run --locked --release --features algebraic --example general_log_scaling
cargo run --locked --release --features algebraic --example schedule_scaling
cargo run --locked --release --features algebraic --example public_setup_scaling
cargo run --locked --release --features algebraic --example batch_scaling
cargo run --locked --release --example belt_scaling
cargo run --locked --release --example belt_queries
cargo run --locked --release --example proof_reuse
cargo run --locked --release --features algebraic --example forest_scaling
cargo run --locked --release --features algebraic --example deferred_forest -- 2600 16384
cargo run --locked --release --features algebraic --example compact_forest -- 3000 16384
cargo run --locked --release --features algebraic --example precomputed_scaling
cargo run --locked --release --features algebraic --example coefficient_screening
```

The ATS crate's declared minimum Rust version is 1.85; the measured toolchain is recorded in the benchmark report. Elliptic-curve dependencies are disabled by default. The separate [RoKoko screen](benchmarks/rokoko-incremental/README.md) has its own manifest, lockfile, pinned nightly toolchain instructions, and upstream checkout requirement; it is not an ATS dependency.

`replay` also accepts standard input, with one request and response per line:

```json
{"op":"append","key":"alice","value":"key-v1"}
{"op":"checkpoint"}
{"op":"lookup","key":"alice"}
{"op":"audit","old":0}
```

This is an in-memory research runner. Retain the input journal to reconstruct state. It does not include a network service, durable database, user signatures, checkpoint signatures, or a gossip deployment. Append returns an index; checkpoints are calculated only when requested, keeping append and publication costs separate. CLI strings use UTF-8; the library supports arbitrary byte strings.

Detached verification:

```text
ats verify-lookup CHECKPOINT.json KEY PROOF.json
ats verify-latest CHECKPOINT.json KEY PROOF.json
ats verify-suffix-absence CHECKPOINT.json KEY START PROOF.json
ats verify-inclusion LOG_CHECKPOINT.json INDEX RECORD.json PROOF.json
ats verify-consistency OLD_LOG_CHECKPOINT.json NEW_LOG_CHECKPOINT.json PROOF.json
ats verify-audit OLD_CHECKPOINT.json NEW_CHECKPOINT.json PROOF.json
```

These files contain the corresponding subobjects of a replay response's `result`. **Authenticate checkpoints independently. Extracting both a checkpoint and its proof from one untrusted response establishes only internal consistency.** `verify-consistency` checks the ordered log; the dictionary/log correspondence requires `verify-audit`. The CLI limits each request or proof input to 16 MiB; divide larger audits into batches.

## Library example

```rust
use ats::dictionary::{Auditor, Dictionary};

fn main() -> Result<(), ats::Error> {
    let mut server = Dictionary::new();
    server.append(b"alice", b"key-v1")?;
    server.append(b"alice", b"key-v2")?;
    let checkpoint = server.checkpoint();

    let mut auditor = Auditor::new(); // Start from the known empty state.
    auditor.advance(checkpoint, &server.prove_audit(0, 2)?)?;
    auditor.verify_lookup(b"alice", &server.lookup(b"alice"))?;
    Ok(())
}
```

This verifies the complete *recorded* history. It does not decide whether a user authorized each change. Service authentication, append authorization, checkpoint freshness, and communication to detect forks belong to the surrounding protocol.
