# General Transparency Logs: Construction Study

The objective is a demonstrable improvement over current state-of-the-art methods for general transparency logs, including certificate transparency. Arbitrary query frequency, arbitrary queried positions, historical checkpoints, and offline auditors are part of the objective. An advantage restricted to rare queries, recent entries, a selected key distribution, or infrequent checkpoint publication does not satisfy it.

The user has additionally requested separate optimization of logs with and without key non-membership/latest queries. [SCENARIOS.md](SCENARIOS.md) specifies both interfaces, the current implementations and their distinct completion gates. The positional objective is preserved; it does not substitute for the stronger key-transparency objective.

The current candidate is an increasing-arity hierarchy of polynomial commitments with historical proof caches. The Rust prototype implements positional inclusion and prefix consistency, including historical endpoints. Its provisional operation analysis is promising for proof depth, but preprocessing, storage, finite capacity, concrete performance, and novelty remain significant issues. **A qualifying SOTA result has not been established.**

A subsequent [completed-child forest](FOREST_RESEARCH.md) changes the append algorithm and frontier proof while reusing these polynomial primitives. Under the summable schedule it avoids the per-append active-path traversal, and it stores triangular historical opening rows. This document preserves the original hierarchy's algorithms and bounds for comparison; the forest has its own analysis and implementation.

[The stricter time/space assessment](SPACE_TIME_RESEARCH.md) derives and implements a slower-growing branching schedule. It removes the extra historical-cache factor for proportionately provisioned capacity while retaining the same asymptotic proof depth. The original square-capacity schedule remains described below so its measurements and costs stay reproducible. Neither schedule has established practical superiority over hash logs.

## Comparison requirements

An ordered transparency log commits to a sequence of arbitrary byte strings. Inclusion binds a record to a particular position and checkpoint size. Consistency binds two checkpoints to a prefix relation. The surrounding system authenticates the log identity and checkpoints, publishes and serves records, and lets observers compare views. Certificate transparency additionally includes submission promises and a merge deadline; replacing the commitment primitive does not implement those service obligations.[^ct]

The comparison must account separately for n stored records, configured capacity N, security parameter λ, publication count, arbitrary query count, and audit interval length. Costs include initialization and parameter derivation, worst-case and amortized append, publishing the commitment, current and historical proof generation, verification, communication, server storage, verifier state, and capacity expansion. Group operations, field operations, hashes, and actual byte processing require separate counts before comparing wall-clock measurements.

Complete-key dictionaries add another obligation: prove that all recorded values for a key are returned. The existing dictionary baseline provides that functionality through explicit map/log auditing. The new ordered-log candidate does not yet improve that auditing. A positional-log result must be compared with positional-log SOTA; it cannot be advertised as beating Merkle² or AAD by dropping their additional query semantics.

## Additional primary literature

The earlier comparison in [RESEARCH.md](RESEARCH.md) remains relevant, but general-log work requires additional baselines:

| Work | Relevant contribution | Implication for this study |
|---|---|---|
| Better Prefix Authentication, 2023 | Binary and ternary linking schemes reduce metadata and positional-certificate costs within their model | The original CT tree is not the only hash-based baseline |
| Merkle Mountain Belt, 2025 | Constant-time append including commitment maintenance, logarithmic worst-case membership, and increment-sensitive synchronization | O(1) root publication is already possible with known hash constructions |
| Aggregatable Subvector Commitments, 2020 | Constant-size KZG openings, public witness-update formulas, and strengthened batch-opening binding | Linear commitments and single-witness updates are established ingredients |
| Verkle Trees, 2018 | Hierarchical vector commitments trade construction costs against proof depth | Replacing hashes by vector commitments alone is not novel |
| Reckle Trees, CCS 2024 | Recursive arguments maintain succinct batch proofs under updates | Generic recursive compression is another existing baseline |
| FlexProofs, 2026 preprint | Linear-time generation of all openings with a tunable heavy-operation tradeoff | Static proof generation has advanced beyond the older examples |

These descriptions follow the respective primary sources.[^better][^belt][^asvc][^verkle][^reckle][^flex] The Merkle Mountain Belt's advantages must not be reduced to its recent-entry application examples: its stated bounds also cover old entries and general increments. The linking-scheme notion of a positional certificate differs from a single CT inclusion proof; their numeric constants cannot be compared without matching the exchanged objects.

The witness-update lower bounds concern how many independently held witnesses become invalid.[^lower] The candidate below maintains a shared server representation and produces a requested proof from it. It does not promise that old client witnesses remain valid or that refreshing every independently held proof takes the server's append time. There is no contradiction with those lower bounds.

## Candidate structure

Let the leaf-level node capacity be C₀=2. For level ℓ≥1, choose branching factor Bℓ=Cℓ₋₁ and capacity Cℓ=Cℓ₋₁². The first capacities are 2, 4, 16, 256, and 65,536. A configured capacity N=Cℓ therefore has h=ℓ+1=1+log₂(log₂ N) commitment levels.

A level-ℓ node commits to its vector of child encodings. A completed child never changes. At most one child is partial, and subsequent appends modify that child until it completes. Child encodings bind the child level, occupied length, and commitment. Record encodings bind the global index, length, and contents. Unused slots are zero field elements. Checkpoints bind the configured parameter context, sequence size, and root commitment.

This uses only the append-only property, which is intrinsic to the target problem. It makes no assumption about which entries are queried or how often. It does, however, currently assume a fixed configured capacity and preprocessing for that capacity.

### Integer-domain commitments

For a node of width B, use field points zᵢ=i for 0≤i<B. Let

```text
A(X) = product_{j=0}^{B-1} (X-j)
D_i  = A'(i)
L_i(X) = A(X) / ((X-i) D_i)
F(X) = sum_i v_i L_i(X)
C = [F(tau)]_1.
```

Distinctness requires B smaller than the field characteristic. An evaluation witness at i is the commitment to `(F(X)-v_i)/(X-i)`, checked by the usual KZG pairing equation. Integer points let the verifier form i directly; computing `omega^i` must not silently add a logarithmic field-operation term to an otherwise constant-operation node verifier.

Changing vⱼ by δ changes the commitment by `δ[L_j(tau)]_1`. A witness at i changes by δ times the commitment to

```text
U_i,j(X) = (L_j(X) - indicator(i=j)) / (X-i).
```

For i≠j, partial fractions give

```text
U_i,j(X) = (L_j(X) - (D_i/D_j)L_i(X)) / (j-i).
```

The diagonal witnesses are precomputed. These are applications of known KZG witness-update formulas, not a novelty claim.[^asvc]

### Prefix preservation

Let `Z_m(X)=product_{i=0}^{m-1}(X-i)`. Two node vectors agree on the first m positions exactly when

```text
Z_m(X) divides F_new(X) - F_old(X).
```

The proof contains `Q=[(F_new-F_old)/Z_m]_1`. With authenticated `V_m=[Z_m(tau)]_2`, verification checks

```text
e(C_new - C_old, [1]_2) = e(Q, V_m).
```

For m=0 the relation is vacuous and uses a canonical empty proof. For m=B the two commitments must be equal; the implementation uses a canonical equality case. Proper prefixes require the quotient and an authenticated divisor.

The outer log applies this relation to every fully occupied child preceding the old checkpoint's boundary. If that boundary cuts through a child, it authenticates that child's old and new commitments through two ordinary openings, then recursively proves the prefix relation inside the child. Only one child is partial at each level. This checks the full old prefix, rather than sampling entries or merely checking the newest record.

### Precomputed quotient updates

Define `P_m,j(X)=L_j(X)/Z_m(X)` for j≥m. The numerator vanishes at every root of the denominator, so these are polynomials, not secret rational-function oracles. Start with `P_0,j=L_j`. Their public recurrence is

```text
P_(m+1),j = (P_m,j - (D_m/D_j) P_m,m) / (j-m),   j>m.
```

It follows from partial fractions after removing the root m. The whole triangular table contains B(B+1)/2 G1 elements and can be derived from public Lagrange commitments in O(B²) group operations. This preprocessing is counted explicitly and shared by all nodes of the same width.

For a node with t frozen children, retain the commitment, its B ordinary opening witnesses, and the suffix quotients for m≤t. Freezing child t adds `v_t P_m,t` to each applicable suffix quotient. It also updates every ordinary witness using `U_i,t`. This costs O(B) group operations and O(B) new historical storage per completed child.

An active child's current value adds one correction to a requested ordinary witness or prefix quotient. Thus a single node's requested historical proof needs only a constant number of group operations once the historical rows are retained. The storage cost is essential to this claim.

### Authenticating the divisor table

An untrusted server cannot simply supply Vₘ: the verifier must know it is the prescribed polynomial commitment for m. Storing all divisors in every client would introduce O(B) verifier state.

The prototype instead commits to the encodings of the static divisor table under an independent integer-domain KZG setup. A proper-prefix proof includes the G2 divisor and its ordinary opening under the authenticated table commitment. This adds a constant number of points and pairing terms per node. The table commitment and both verifier keys must be authenticated as part of setup.

The public derivation is now implemented: `PublicPowers::from_points` validates both source-group power lists, and `PrefixParameters::from_public_powers` derives the basis, quotient/divisor tables, and authentication witnesses without access to either secret. The experimental local constructor generates powers and uses that same derivation. This does not implement an MPC ceremony, authenticate its output, or establish secret erasure. [The security document](ALGEBRAIC_SECURITY.md) separates algebraic validation from those provenance requirements and counts the validation pairings.

## Historical queries and cost accounting

At a historical size m, at most one node per level is partial. Its commitment is reconstructed from the cached completed-child prefix plus its recursively reconstructed partial child. The prototype collects that boundary once. A subsequent inclusion or consistency traversal reuses it, avoiding an accidental O(h²) reconstruction cost.

For n≤N records, bounded record lengths, and cryptographic operations counted at fixed security parameters, the implemented scheduling gives the following candidate bounds:

| Operation or resource | Bound | Reason |
|---|---|---|
| Parameter preprocessing | O(N) group and field operations | Shared quotient tables dominate the squared widths |
| Public parameter storage | O(N) group elements | Largest triangular table has width √N |
| Log initialization | O(√N) storage initialization | Initial partial path allocates its opening rows |
| Append including current root | O(h) amortized; O(√N+h) worst case | A width-B refresh occurs once per B appended records at that level |
| Current checkpoint retrieval | O(1) | Append maintains the root |
| Historical checkpoint | O(h) | One boundary path |
| Historical or current inclusion generation | O(h) | One cached witness plus at most one correction per level |
| Inclusion verification and proof size | O(h) | Constant operations and group elements per level |
| Arbitrary prefix proof generation | O(h) | Two boundary paths and constant quotient work per visited level |
| Prefix verification and proof size | O(h) | Constant pairing work and authentication per visited level |
| Historical server state | O(nh+√N) group elements, plus records | Historical witness rows are retained |
| Detached verifier state | O(h) group elements | A constant-size node verifier per level |

The bounds above are an operation analysis of a fixed-capacity family, not a theorem that it dominates current SOTA. In particular, `O(log log N)` is not automatically `O(log log n)` for a heavily overprovisioned deployment. There is currently no expansion protocol preserving the claimed costs and historical checkpoints.

For the amortized append count, level ℓ refreshes Bℓ witnesses only after a child of capacity Cℓ₋₁=Bℓ completes. Consequently n appends cause at most n/Bℓ such refreshes, costing O(n) at that level. Ordinary active-path commitment changes add O(n) at that level. The leaf level has constant width. Summing over h levels gives O(nh) work after initialization. The constructor preallocates the initial partial path, so its capacity-dependent initialization is not hidden in the first append.

At one level, a node with t completed children stores O(tB+B) elements, and a full node covers B² records. Summing across full nodes and the one partial node gives O(n+B) elements. Summing over levels yields O(nh+√N). Dropping old rows would improve storage but invalidate the stated arbitrary-historical-query bound.

## Conditional security composition

The following is a proof outline for the abstract construction. It is not a machine-checked proof of the Rust implementation.

[The explicit binding argument](ALGEBRAIC_SECURITY.md) now states the two-source SBDH assumption, node and log disagreement games, public simulability of the tables, and the zero-prefix/single-position reduction. It also identifies why public benchmark seeds are outside the theorem's assumptions.

Assume correctly generated and authenticated parameters; an appropriate asymmetric-pairing strengthened KZG batch-opening-binding assumption; KZG evaluation binding for the independent table-authentication commitments; and collision resistance of the domain-separated hash-to-field encodings. The strengthened binding notion must prohibit contradictory values at an overlapping position of a batch opening and a single opening.[^asvc]

**Node prefix soundness.** An accepted prefix proof is a batch opening of `C_new-C_old` to zero on the preserved positions. Suppose accepted ordinary openings of C_old and C_new disagree at one such position i. Subtracting their opening witnesses gives an accepted ordinary opening of the difference commitment at i to a nonzero value. That contradicts strengthened batch-opening binding. The authenticated table ensures the verifier used the intended divisor rather than a server-selected one.

**Hierarchy inclusion binding.** Compare two accepted paths for different values at the same position under one checkpoint. If a child encoding differs at a common parent commitment, ordinary evaluation binding fails. If the encodings agree but distinct child objects produced them, hash-to-field collision resistance fails. Repeating this argument reaches the record encoding, which binds both index and contents.

**Hierarchy prefix soundness.** Choose a position below the old size whose accepted old and new values disagree. At each level it either lies inside a fully preserved child, where node prefix soundness equates its child encodings, or inside the single partial child whose two commitments are explicitly authenticated and recursively checked. The former case reduces to inclusion binding or a hash-to-field collision; the latter descends one level. At the leaf level no partial child remains, so a disagreement contradicts node prefix soundness.

These statements concern cryptographic consistency relative to pinned checkpoints. They do not establish data availability, submission authorization, freshness, or agreement between isolated clients. No experiment can establish unconditional binding of fixed-size computational commitments against unbounded computation. The setup, encoding, and implementation must remain within the stated assumptions.

## Implemented evidence

The local algebra is in [prefix.rs](../src/algebraic/prefix.rs), and the hierarchy is in [general_log.rs](../src/algebraic/general_log.rs). They are enabled only by the optional `algebraic` feature and are separate from the default hash backend.

The tests compare cached openings with independent coefficient interpolation and polynomial division. They compare hierarchical roots with independent flat evaluation-vector commitments, check every small historical prefix pair, and verify exported proofs after dropping both log state and prover parameters. Negative cases include altered records, altered earlier histories, wrong prefix lengths, substituted divisors, wrong parameter contexts, rollback, malformed paths, and invalid empty roots. These are finite conformance checks, not evidence of cryptographic hardness or novelty.

The experiment covers current first, middle, and last entries, as well as an old first entry under a historical checkpoint. It also measures an arbitrary consistency interval. It reports setup, initialization, historical cache size, proof elements, and append including root publication. A same-process hash baseline publishes a root after every append. The experiment does not benchmark third-party SOTA implementations.

```sh
cargo test --locked --all-features
cargo run --locked --release --features algebraic --example general_log_scaling
```

The original height constructor supports at most 65,536 configured records. Explicit schedules support node widths through 256 and total capacity fitting in u64; this is still a bounded laboratory implementation. Proof-size accounting sums compressed group encodings and the indicated local tags; a complete interoperable wire codec is not implemented. All deterministic experimental setup seeds are public and unsuitable for deployment.

[The measured results](GENERAL_LOG_BENCHMARKS.md) show that the current prototype is substantially slower than the same-process hash baseline and uses more storage. Its payloads are also larger at the occupied sizes measured so far. Those results prevent treating the candidate's depth bound as an established practical improvement.

## Remaining research obligations

| Requirement | Evidence needed | Current state |
|---|---|---|
| General workload semantics | Arbitrary record/index/endpoint algorithms and validation | Small-instance implementation exists |
| Better than current SOTA | Aligned comparison with linking schemes, MMB, relevant vector commitments, and dictionary systems where applicable | Not established |
| Novel construction or improved frontier | Detailed prior-art mapping, including proof-maintenance and hierarchical commitments | Incomplete |
| Full security argument | Exact games, asymmetric assumptions, parameter distribution, reductions, and independent review | Conditional outline only |
| Practical cost improvement | Repeated measurements of matching implementations at realistic scales | Not established |
| Capacity growth | A proved transition preserving old commitments and bounds | Missing |
| Public parameter derivation | Reproducible derivation and validation from authenticated ceremony output | Algebraic validation/derivation implemented; ceremony authentication and provenance missing |
| Complete-key dictionary advantage | Key-history completeness and economical map/log correspondence | Not implemented in this candidate |

The next mathematical questions are whether shared-parameter opening aggregation can reduce pairing and communication constants; whether historical proof rows can be compressed without restoring logarithmic or linear query work; and whether capacity expansion can retain the depth advantage without a quadratic provisioning gap. A common-trapdoor aggregation must be analyzed under the actual setup distribution before it changes the security claims. None of these questions is treated as solved by the current prototype.

[AGGREGATION_RESEARCH.md](AGGREGATION_RESEARCH.md) specifies a two-key setup distribution and proves the error bound for verifier-randomized batching. The optional batched inclusion and consistency methods are implemented, including the remaining divisor pairing terms. They preserve the original proof objects and do not establish the still-unresolved security argument for compressed proofs.

[CODE_COMMITMENT_RESEARCH.md](CODE_COMMITMENT_RESEARCH.md) studies code-based alternatives and records a third-party WHIR static experiment. It supplies an explicit update-density argument and matrix-layout qualification, but no dynamic PCS log construction. The benchmark measures static field-vector commitment and evaluation; it cannot replace the historical-interface measurements required above.

## Sources

[^ct]: B. Laurie et al., [RFC 9162: Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162.html), 2021, Sections 2, 4, 5, and 11.
[^better]: Aljoscha Meyer, [Better Prefix Authentication](https://arxiv.org/abs/2308.15058), 2023, Sections 4–6. See also [SoK: Authenticated Prefix Relations](https://arxiv.org/abs/2308.13836) for the formal comparison model.
[^belt]: Alfonso Cevallos, Robert Hambrock, and Alistair Stewart, [The Merkle Mountain Belt](https://arxiv.org/abs/2511.13582), 2025 preprint, Theorem 1 and Tables 1–3.
[^asvc]: Alin Tomescu et al., [Aggregatable Subvector Commitments for Stateless Cryptocurrencies](https://eprint.iacr.org/2020/527), 2020, Sections 2.1–2.2, construction and update formulas, and Appendix C.1, Definition 8.
[^verkle]: John Kuszmaul, [Verkle Trees](https://math.mit.edu/research/highschool/primes/materials/2018/Kuszmaul.pdf), 2018.
[^reckle]: Charalampos Papamanthou et al., [Reckle Trees: Updatable Merkle Batch Proofs with Applications](https://eprint.iacr.org/2024/493), CCS 2024, Sections 1 and 3.
[^flex]: Jing Liu and Liang Feng Zhang, [FlexProofs: A Vector Commitment with Flexible Linear Time for Computing All Proofs](https://arxiv.org/abs/2601.03031), January 2026 preprint, Sections 1 and 4.
[^lower]: Joseph Bonneau et al., [Merkle Mountain Ranges Are Optimal: On Witness Update Frequency for Cryptographic Accumulators](https://eprint.iacr.org/2025/234), 2025, introduction and stated witness-update model. The result does not directly lower-bound the cost of maintaining a shared proof representation.
