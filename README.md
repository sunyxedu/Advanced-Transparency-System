# Advanced Transparency System — Rust research edition

A Rust research project targeting general transparency logs, including certificate-transparency workloads with arbitrary query frequency and historical queries. The original C++ files are preserved unchanged in `legacy/`. All active builds, examples, and verifiers use Rust, without OpenSSL.

**This rewrite does not establish a new state of the art and has not received an independent security audit or machine-checked security proof.** The default implementation is a baseline built from standard hash commitments. Its security argument assumes collision-resistant hashing, correct implementation, and authenticated, audited checkpoints. It does not promise unconditional security.

The project treats positional append-only logs and key transparency as separate research targets. Key transparency additionally requires authenticated absence, latest values, complete key histories, and verified correspondence between the index and log.

Research notes and generated experiment data are kept locally and excluded from Git. Source code, tests, and benchmark programs remain tracked.

## Implemented

- Ordered log: positional inclusion, historical checkpoints, and compact-range prefix consistency.
- Dictionary: complete ordered histories, authenticated absence, latest-by-key and suffix absence at audited checkpoints. Latest queries verify only the final history link. Compressed internal storage uses one sparse Merkle leaf per distinct key.
- Auditing: verifies each history-chain update against the same record appended to the ordered log. `Auditor` advances its state only after successful verification.
- Detached verifiers, a JSONL command-line runner, regression tests, Rust CI, and reproducible experiments.
- Optional KZG laboratory: single evaluation openings for a fixed-capacity vector, with a 48-byte witness. **It does not prove append-only evolution and is not a dictionary backend.**
- General-log candidate: an increasing-arity KZG hierarchy with historical inclusion and prefix consistency. It has fixed capacity and additional algebraic security assumptions; it is not an established SOTA result.
- Completed-child forest candidate: updates only carry levels, retains triangular witness histories, and proves arbitrary historical inclusion and consistency. Its summable schedule has constant amortized arithmetic work; setup, retained history and worst-case allocation costs remain additional obligations.
- Optional deferred forest: publishes identical checkpoints while servicing witness rows over later appends. Historical queries remain available through one-delta corrections, including when appends stop. Its O(h) worst arithmetic bound excludes unbounded allocation/copying bursts, and unfinished queries need witness corrections.
- Optional compact public prefix tables: retain 2B-1 points per width instead of B(B+1)/2. Deferred column preparation preserves the forest's historical proof bounds with extra append arithmetic. The total linear parameter bound requires ordinary-update precomputation to be disabled.
- Experimental parameter derivation: validates public monomial powers and derives node tables without trapdoors. Ceremony authentication and provenance remain external requirements.
- Optional public update precomputation: trades extra prover parameter storage for faster appends, preserving the same checkpoints, proofs, and verifier. Parameter derivation is a separate cost.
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

The ATS crate's declared minimum Rust version is 1.85; benchmark programs can be run with the commands above. Elliptic-curve dependencies are disabled by default. The separate RoKoko screen has its own manifest and lockfile, requires a compatible nightly toolchain and upstream checkout, and is not an ATS dependency.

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
