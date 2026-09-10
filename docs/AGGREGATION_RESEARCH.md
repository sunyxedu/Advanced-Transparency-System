# Shared Parameters and Opening Aggregation

The measured algebraic candidate is substantially slower than the hash baseline. Reducing pairing work is a necessary experiment, but it does not by itself solve the required time/space comparison. This note separates batching verification of received proofs from compressing those proofs. Randomized batching is now implemented for inclusion and consistency; compressed proofs are not enabled.

## A shared-primary setup distribution

Generate two independent public power sequences with secrets a and b, through degree D at least as large as every node width. Derive each level's ordinary basis and prefix divisors from the a powers, and derive its divisor-authentication polynomial from the b powers. Repeated widths may share exactly the same derived tables. The levels still have their prescribed widths, capacities, ordered contexts, and level/length-sensitive child encodings.

All derived parameters are public functions of these two sequences. In the primary-key reduction, the simulator receives the a challenge powers, samples b, and derives every level. In the authentication-key reduction it receives the b challenge powers, samples a, and again derives every level. Thus the node and log binding arguments in [ALGEBRAIC_SECURITY.md](ALGEBRAIC_SECURITY.md) also apply to this specified two-key distribution, with the assumption covering the largest exposed degree D. Reusing a primary key across levels does not introduce a rational-function oracle or require a new secret.

This claim is about that specified distribution. Merely observing two distinct degree-one points would not prove independent generation, and accepting algebraically consistent powers would not establish that their secrets are unknown. The original local hierarchy constructor still samples separate sources per level. `GeneralParameters::from_shared_powers` now constructs the two-key variant from two caller-authenticated inputs. Its derived per-level tables are separately allocated, including repeated widths; the implementation does not claim additional cache savings from table deduplication.

## Batching received ordinary openings

Suppose every received opening uses the same primary secret a. For claim j, let C_j be its commitment, y_j its claimed field value, z_j its point, and P_j its ordinary KZG witness. After validating points, dimensions, encodings, and the entire log path, rewrite each equation as

```text
e(C_j - y_j g1 + z_j P_j, g2) = e(P_j, [a]_2).
```

The verifier samples independent uniform r_j in F_p **after the full proof is fixed**, then checks

```text
e(sum_j r_j (C_j - y_j g1 + z_j P_j), g2)
    = e(sum_j r_j P_j, [a]_2).
```

This uses O(k) field/group operations and one two-term pairing equation for k openings. All original witnesses remain in the received proof. Every untrusted point still needs its subgroup check. Empty batches, mixed keys, malformed paths, and incorrect indices must be handled before batching rather than being hidden inside the random equation.

**Soundness of the batching step.** Fix the received claims and proofs. Write each equation's residual as E_j in GT. If some E_j is nonidentity, condition on all coefficients except its r_j. Since GT has prime order p, exactly one value of r_j can make `product_j E_j^r_j=1`. The false-accept probability is therefore exactly 1/p for this fixed invalid batch. An adaptive adversary selecting the batch before the verifier's independent coins has the same upper bound by averaging. Across Q checks, the union bound is Q/p. This is an information-theoretic statement about batching equation checks; the underlying commitment remains computationally binding under its separate assumptions.

Fresh private verifier randomness is essential to that argument. A publicly predictable benchmark seed, or hashing a proof into coefficients, is not justified by the same proof. A non-interactive Fiat–Shamir version would require its own random-oracle analysis. Randomized batching is standard algebraic verification, not a novelty claim for ATS.

The exact 1/p bound assumes independent uniform field coefficients. Instantiating the coins with a CSPRNG additionally relies on that generator's security; a reduction adds its distinguishing advantage. Rust's `CryptoRng` marker alone cannot establish correct seeding or unpredictability. The benchmark uses OS randomness for verification and keeps its public setup seeds separate.

This ordinary-opening identity does not eliminate every prefix term. A prefix equation also pairs its quotient with a divisor that varies with the preserved length. Those terms cannot all be replaced by the single `[a]_2` term above. The implementation gives each ordinary, authentication, and prefix equation an independent coefficient, then combines their product into one multi-pairing. The same residual argument proves the 1/p bound for any fixed batch containing an invalid equation.

With g proper-prefix steps and r boundary pairs, the deterministic consistency verifier performs 2g+2r two-term pairing equations. Batching retains g divisor terms, one common-generator term, an authentication-key term when g>0, and a primary-key term when r>0. Thus it uses `g+1+indicator(g>0)+indicator(r>0)` pairing terms and one final exponentiation. An inclusion path uses two pairing terms, plus O(h) group work. None of this changes proof bytes, append time, historical cache space, or proof generation.

## Implemented API and checks

`LogVerifier::verify_inclusion_batched` and `verify_consistency_batched` accept the original proof objects and a caller-supplied cryptographic RNG. They queue equations only after checking contexts, sizes, path structure, keys, indices, and all relevant subgroup memberships. No verifier coefficients are drawn until the complete path has passed those checks. Canonical genesis/equal-size cases remain deterministic. The queued equations must use the specified shared keys; the API rejects incompatible keys instead of combining them incorrectly.

The deterministic methods remain available and use the original per-equation pairing checks. Both modes use common structural traversal code; independent tree and polynomial references remain in the tests. New tests cover every small historical position/prefix interval under shared powers, unequal node widths, detached verification, altered prefix quotients, authentication witnesses, boundary openings, incorrect records, and rejection before randomness for malformed paths or incompatible keys.

Use fresh private coins, for example `rand::rngs::OsRng`, for a real verification invocation. Predictable seeded RNGs in unit tests are fixed conformance fixtures and must not be copied into a deployment.

## Compressing witnesses is a different claim

The known random-evaluation multiproof approach fixes the opening claims, derives a challenge r, commits to a weighted sum of quotient polynomials, and then checks a relation at a second challenge t.[^feist] For KZG witnesses `P_j=[(f_j(X)-y_j)/(X-z_j)]_1`, the following honest-prover identities are immediate when t differs from every z_j:

```text
D  = sum_j r^j P_j
Pi = sum_j r^j/(t-z_j) P_j
E  = sum_j r^j/(t-z_j) (C_j-y_j g1) - D
e(E,g2) = e(Pi,[a-t]_2).
```

The identity for Pi follows by factoring X-t from the difference between the two weighted polynomial expressions. It shows how an honest KZG aggregator can compute the two group elements from cached witnesses. It is a completeness calculation, not a soundness proof against arbitrary adversarial D and Pi. In particular, applying Schwartz–Zippel requires a justified bound and interpretation for the committed objects; ordinary evaluation binding alone must not be silently treated as a polynomial extractor.

The generic multiproof post discusses polynomial access, while the specialized identity above uses KZG's quotient-witness representation. The literature also distinguishes private and public aggregation, with different definitions and proof obligations.[^halo][^oblivious] Those definitions and reductions must be reconciled before exposing a compressed verifier. A short formula or a successful honest test would not settle that issue. This repository does not yet claim a sound, novel, noninteractive proof-only aggregation protocol.

A subsequent [cached-opening study](CACHED_OPENING_AGGREGATION.md) proves a scoped public-coin statement under timely algebraic representations and power-SRS secret recovery. It explicitly groups repeated points and bounds both challenge exceptions, then measures a Rust implementation against independent coefficient construction. This supplies a conditional interactive result; it does not establish the Fiat–Shamir version above or replace the library's original security assumptions. Compressed proofs remain outside the ATS backend.

The later [detached study](DETACHED_OPENING_AGGREGATION.md) separately proves a raw-oracle query bound under an explicit query-algebraic model and implements canonical transcripts in Rust. It accounts for counter probes, adaptive statement choices and out-of-order hash queries. The [higher-degree divisor analysis](DIVISOR_AGGREGATION.md) also identifies the shifted-witness and scalar divisor costs of extending the equation to prefixes. These scoped results do not supply a new log-game reduction or an established SOTA backend.

In particular, Halo Infinite's Definition 5.1 includes outputting an opening and polynomial for the aggregated commitment, and Theorem 5.2 compiles the PCS with additional homomorphism-preimage machinery. Merely producing D and Pi from group-valued witnesses does not supply that output or instantiate that theorem. The log's disagreement games are different and need their own reduction; comparing only the published communication counts would conflate the two tasks.

Even if justified, compression would retain the intermediate child commitments. For a height-h inclusion path it would change the simple compressed-point accounting from `48(2h-1)` to `48(h+1)` bytes, while leaving the historical proof-cache problem and append work. The formula is a proposed payload count, not a measured result or an implemented wire format.

## Experiment and success boundary

`cargo run --locked --release --features algebraic --example batch_scaling` measures the two-key hierarchy with unchanged inclusion and consistency proofs. It alternates verification order, includes subgroup checks, group accumulation, fresh OS randomness and residual prefix terms, and records setup phases separately. It compares both algebraic verifiers against a same-process hash baseline for current/historical inclusion and prefix consistency. A subsequent compressed-proof experiment needs the additional security argument above first.

Neither experiment can be called the requested SOTA result solely because it improves the earlier candidate. Server authentication storage, proof size, append/publication, arbitrary current and historical proof generation, verification, setup, and capacity growth remain part of the objective.

[^feist]: Dankrad Feist. *PCS multiproofs using random evaluation*, 2021. https://dankradfeist.de/ethereum/2021/06/18/pcs-multiproofs.html
[^halo]: Boneh, Drake, Fisch, and Gabizon. *Halo Infinite: Proof-Carrying Data from Additive Polynomial Commitments*, 2021. https://iacr.org/archive/crypto2021/12826307/12826307.pdf
[^oblivious]: Garg, Goel, and Wang. *How to Prove Statements Obliviously?*, Appendix A. https://eprint.iacr.org/2023/1609
