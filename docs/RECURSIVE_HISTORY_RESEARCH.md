# Recursive certificates for arbitrary historical intervals

Research date: 2026-09-10. This study changes the certificate representation instead of attempting the restricted projector recombination ruled out in the [preceding analysis](HISTORICAL_COMPOSITION_RESEARCH.md). It specifies a conditional construction for arbitrary historical positions and prefixes, gives its disagreement reduction and complete cost parameters, and implements its relation and archive in Rust. **The Rust model retains explicit traces. No recursive cryptographic prover, succinct verifier, performance improvement or new SOTA result is claimed.**

## What the primary sources establish

Bunz, Chiesa, Mishra and Spooner's [TCC 2020 conference version](https://iacr.org/archive/tcc2020/12550115/12550115.pdf), Sections 1.1 and 2.1–2.4, separates accumulation proving, accumulation verification and final deciding. Its recursive compiler also proves that accumulation steps were checked. The decider may be polynomial in circuit size. Section 2.4.1 still constructs an evaluation proof during accumulation; Section 2.4.2 accumulates ordinary KZG equations whose second-group inputs can be made common. These are specific interfaces, not a compiler for arbitrary projector equations. The standard-model recursive transformation and random-oracle accumulation instantiations have distinct qualifications. This 17-page conference overview refers to the full version for formal definitions and proofs. Its browser-extracted text was inspected; direct file retrieval and page rendering failed, so no local PDF fingerprint or full-proof audit is claimed.

Carla Rafols's [ZKProof7 slides](https://github.com/zkpstandard/docs/raw/master/pages/presentations/2025-03-w7/20250324-zkproof7--Carla-R%C3%A0fols--Holography-Accumulation.pdf) distinguish full recursion, atomic accumulation and folding. Slides 19–20 describe deferring public linear checks without passing witness information to the next stage. Slides 32–36 separately address verifying one's own contribution to an aggregate. Slide 35 supplies sibling statements and two-input folding proofs along a logarithmic path, plus a root proof. Thus that displayed method retains logarithmic local verification. All extracted slide text and nine selected rendered pages were inspected. This is a 2025 presentation, not an audit of the 2026 paper's complete construction or benchmarks.

The [arkworks PCD source](https://github.com/arkworks-rs/pcd/tree/b676c2745d1d229b2d3e290db7c5a1e27164a85a) was cloned at commit `b676c2745d1d229b2d3e290db7c5a1e27164a85a`, dated March 23, 2021. Its interface composes messages and prior proofs; the inspected example uses the MNT-298 cycle. Its manifest has floating Git dependencies and its README labels it a research prototype. Only the manifest, interface, selected implementation and example were read. It was neither built nor adopted, and no contemporary security level or performance is inferred from it.

The useful interface to pursue is a stateless, extractable proof for a composable interval relation. Fast checking of an aggregate alone does not supply this interface.

## Exact relation and authenticated statements

Fix a context `ctx`, suite, genesis rule, and counter width W. Integers are canonical values in `[0,2^W-1]`; additions and comparisons are checked as integers, not unchecked field arithmetic. Let `H_rec` and `H_step` be length-framed, domain-separated uses of a collision-resistant hash. For arbitrary byte records r_i, define

```text
v_i     = H_rec(r_i)
C_0     = H_genesis(ctx)
C_(i+1) = H_step(ctx, i, C_i, v_i).
```

A checkpoint contains `(ctx,n,C_n)`. It must be pinned by the surrounding transparency protocol. Certificate verification does not authenticate a received checkpoint by itself.

An interval message is `I=(ctx,a,b,A,B)`, with `a<b`. Its meaning is knowledge of a sequence of b-a record digests taking state A at position a to state B at position b. Use a typed recursive predicate with these constructors:

1. **Leaf:** local witness v, `b=a+1`, and `B=H_step(ctx,a,A,v)`.
2. **Join:** two accepted *interval* messages `(ctx,a,c,A,D)` and `(ctx,c,b,D,B)`, with `a<c<b`. The output preserves their outer endpoints. Contexts, middle counters and middle states must match exactly.
3. **Selection:** public `(ctx,i,n,v,C_n)`, with `i<n`; local witness C_i. Compute `D=H_step(ctx,i,C_i,v)`. If `i+1=n`, require `D=C_n`. Otherwise consume an accepted interval `(ctx,i+1,n,D,C_n)`.

An interval node cannot consume a selection node. Base cases, message kinds, suite and parameter identity must be bound by the compiled system. An implementation with a fixed number of input slots must also constrain which slots are active. Merely allocating unused witnesses does not enforce these rules.

Selection deliberately needs only a suffix beginning at i. Its security follows from agreement at the final state and extraction of that suffix, as shown below. It does not assume an efficient inverse of the hash or require retaining a proof from genesis for each selection.

For consistency at `m<n`, verify an interval `(ctx,m,n,C_m,C_n)`. For equal sizes, require equal roots and the canonical empty proof. At size zero, require the prescribed genesis state. Inclusion first hashes the supplied record and verifies its selection statement. Thus neither proof interface assumes a favorable position, short extension or current-only checkpoint.

## Conditional disagreement theorem

Assume a PCD instantiation with the following properties for this exact typed predicate:

- Correct leaf proving, and composition from accepted predecessor messages and proofs without their private witnesses.
- Joint adaptive extraction of compliant finite traces for the at most three accepted certificates in a disagreement game, except with probability epsilon_ext. The extractor supports their actual common parameters and auxiliary information.
- Bounded prover, verifier, proof, key and workspace costs independent of trace length once W and the security parameter are fixed.

These are assumptions on an eventual instantiation, not conclusions from the Rust model or an ordinary SNARK soundness guarantee. In the cryptographic argument, permitted trace lengths are polynomial in the security parameter so full extraction and collision search have polynomial runtime. A concrete reduction must account for depth and loss. No claim is made for unbounded adversaries or an unbounded number of hashes.

**Suffix agreement lemma.** Suppose two extracted sequences use the same context and positions `[i,n)`, end at the same C_n, and disagree in their first digest. Then their recorded hash computations contain a collision in H_step.

**Proof.** Compare the final hash calls. If their inputs differ, equal outputs give a collision. Otherwise their previous states and final record digests agree. Move backward one position. If this never finds different inputs with equal outputs, all digests through position i agree, contradicting the hypothesis. The starting state at i need not be authenticated separately for this argument.

**Inclusion disagreement.** Two accepted selections at the same `(ctx,i,n,C_n)` extract two such suffixes. Different digests give a step-hash collision by the lemma. Distinct byte records with equal digests instead give a record-hash collision.

**Prefix disagreement.** Take accepted old and new selections at position `i<m<n`, under C_m and C_n respectively, and an accepted consistency certificate from C_m to C_n. Concatenate the extracted old suffix `[i,m)` with the extracted extension `[m,n)`. Their matching middle state makes a suffix ending at C_n. Compare it with the new selection's extracted suffix and apply the same lemma. Equal-size consistency reduces to inclusion disagreement. An empty old prefix has no position at which to disagree.

Consequently the disagreement advantage is bounded by `epsilon_ext + Adv_CR`, where Adv_CR includes a collision in either tagged hash domain with the extractor's runtime and auxiliary input. This notation does not silently assume three independent extraction runs: epsilon_ext concerns the joint experiment. A concrete PCD theorem must instantiate it. The result proves the specified local log-binding games; freshness, availability, signatures, record authorization and communicating checkpoints to detect forks remain properties of the surrounding system.

Ordinary existential soundness is insufficient for this proof. An argument that a hash preimage exists does not give the reduction the preimage needed to exhibit a collision. This is why the required trace-extraction interface is explicit.

## Archive and full costs

Cache a certificate for each completed aligned binary interval. A leaf certificate is created on append. Whenever two consecutive equal-size intervals finish, join their certificates once and retain the result. After n appends the exact number of cached certificates is

```text
sum_(j>=0) floor(n/2^j) = 2n-popcount(n).
```

The append ending at size t creates `1+v_2(t)` certificates. The total is below 2n; the worst append creates `1+floor(log2 n)`. Charge all this work before treating append and root publication as complete. Deferring a carry does not establish the same service bound.

For an arbitrary interval `[a,b)`, decompose it into maximal completed aligned intervals. There are k=O(log n) pieces, and each is already archived even if b is an old checkpoint. A balanced join of those pieces uses k-1 new proofs. For inclusion, do this for `[i+1,n)` and add one selection proof; the empty-tail case has no predecessor. Query-created joins can be discarded after answering. The active archive never needs a new historical version of an existing interval.

Let P(W,lambda), V(W,lambda), S(W,lambda), K(W,lambda) and M(W,lambda) bound a compiled node's proving time, verification time, proof bytes, complete public/proving keys, and transient workspace. Include both leaf and recursive circuits in these bounds, and include the final decider and any final compression. Let R be retained raw-record bytes, L the maximum record length and h=ceil(log2(n+1)). Then:

| Operation or state | Conditional bound |
| --- | --- |
| Append with all due certificates complete | O(L+P) amortized; O(L+hP) worst case |
| Current or arbitrary historical checkpoint | O(1) archive access |
| Historical inclusion / consistency proving | O(h(P+S)) for composition and proof material |
| Detached verification, including record hashing | O(L+V) inclusion; O(V) consistency |
| Final proof | O(S), plus the public statement and supplied record |
| Complete persistent state | O(R+n(S+lambda+W)+K) |
| Query workspace | O(M+h(S+lambda+W)) with bounded live joins |
| Initial setup | Full setup for the compiled relation; not charged as zero |

This is a parameterized construction, not a claimed constant-time implementation. In a bit-complexity analysis W must accommodate log n, so P, V, S and K must be evaluated at that growing width. A fixed 64-bit implementation does not prove an asymptotic constant in an unbounded n. Public input processing and proof serialization also cost time.

An archived interval of size 2^j has trace depth j. Combining k pieces by a balanced tree adds at most ceil(log2 k) to the largest input depth; selection adds one more. Therefore these queries have O(log n) dependency depth, in contrast to blindly replaying an n-step recursion chain. This is a depth calculation, not a proved tight cryptographic reduction loss.

The stateless qualification matters. If a folding implementation needs a private witness of D elements to compose a stored accumulator, retaining it for every node costs O(nD). Discarding it requires charging reconstruction. A final short proof cannot erase either cost.

Even the favorable conditional row matches the hash references' linear archive and amortized constant append count rather than improving them. It may reduce final proof or verification dependence on n if a suitable compiler is supplied, but P and V can be much more expensive than hashing. No compiler has been instantiated or timed here. Generic recursion and binary interval caching are prior techniques; no novelty claim is made for their combination.

## Executable Rust relation model

The [Rust example](../examples/recursive_history_model.rs) stores `Arc`-shared explicit trace trees. It implements leaf hashing, typed interval boundary checks, binary append carries, historical covers, balanced joins, selection and full trace expansion. Its checker visits every leaf, so it is **not** a succinct verifier and its runtime must not be used as P or V above.

The diagnostic checks all historical intervals and selections after the complete archive has been built, including empty and equal endpoints. Sixteen fixtures cover all binary four-record histories. Four larger fixtures exercise variable-length records at sizes 32 and 128 under distinct contexts. Extracted leaves are compared with the requested record slice and replayed from the claimed start state. Counts, direct replay results, source fingerprints and process provenance are retained in [the evidence artifact](../benchmarks/recursive-history-model-2026-09-10.json).

| Executed check | Count |
| --- | ---: |
| History fixtures | 20 |
| Appends / cached trace nodes | 384 / 748 |
| Historical prefix cases, including empty intervals | 18,132 |
| Historical selection cases | 17,728 |
| Nonempty interval replays | 17,728 |
| Extracted record/position checks | 727,808 |

The largest fixture used at most 12 cover pieces, 11 query joins and dependency depth 10 including selection. These are observed diagnostic counts, separately supported by the general bounds above. Two release tests also check incompatible order, gaps, overlapping intervals, contexts, middle roots, integer overflow, empty-proof/genesis handling, missing tails and mismatched selections. Release compilation, Clippy with warnings denied and Rust 1.85 checking pass. An initial formatting invocation used an unsupported Cargo option, and Clippy found an index-only loop; both were corrected before the retained run. The root library and Cargo dependency files are unchanged.

Run the model and its tests with:

```sh
cargo test --locked --release --example recursive_history_model
cargo run --locked --release --example recursive_history_model
cargo clippy --locked --release --example recursive_history_model -- -D warnings
cargo +1.85.0 check --locked --example recursive_history_model
```

This establishes an executable relation and an exact target for a compiler. It does not establish that the hypothesized compiler is secure for these messages, that its setup is acceptable, or that its measured performance beats existing general logs. Those remain the next substantive obligations; the SOTA objective remains open.

The subsequent [compiler feasibility screen](RECURSIVE_COMPILER_SCREEN.md) instantiates the SHA-256 leaf as an actual Groth16 circuit and measures recursive verifier gadgets in both MNT-753 cycle directions. Mixed-radix domains make the tested shapes feasible, but real leaf proving already costs seconds before recursive composition. The full PCD prover and joint-extraction argument remain absent, and the measurements reject this implementation path as the sought performance improvement.
