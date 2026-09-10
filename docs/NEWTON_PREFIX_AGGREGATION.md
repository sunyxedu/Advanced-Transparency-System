# Prefix aggregation from the existing history cache

Research date: 2026-09-10. The [previous divisor analysis](DIVISOR_AGGREGATION.md) described a cubic shifted-witness cache for a direct prefix aggregator. That extra cache is avoidable when the server already retains coherent historical prefix witnesses. A telescoping product identity reconstructs the required message from the existing quadratic triangle. This note derives the identity, implements it in Rust and measures its cost.

**The result removes a proposed storage overhead; it does not shrink the existing ATS archive or establish a general-log SOTA improvement.** Construction still reads a number of cached points proportional to the old prefix length. In all 16 measured case medians, the combined local proving and verification time favors the original separate witnesses. The setup remains a public-seed fixture unsuitable for deployment.

## Alternatives checked in the literature

The [CRYPTO 2026 GAPP publisher abstract](https://link.springer.com/chapter/10.1007/978-3-032-35424-2_12), published August 11, describes bPCLB with O(m+n) public parameters and evaluation-proof cryptographic operations for bivariate degrees (n,m), and logarithmic aggregation proof size and verification. Only its abstract, notes and references were accessible; the chapter requires subscription access. The [IBM page](https://research.ibm.com/publications/gapp-generic-aggregation-of-polynomial-protocols) retains the earlier title and a log-squared verifier bound. These versions should not be conflated. Neither accessible description establishes the historical prefix adapter needed here, and no GAPP implementation or theorem is imported.

[Bünz et al.'s inner-pairing-product paper](https://www.iacr.org/archive/asiacrypt2021/130900054/130900054.pdf) supplies another route that works with committed group vectors. Selected introductory material and Section 5.3 were read, and Figure 3/Table 2 on PDF page 20 were visually checked. Its TIPP row charges `6 log k` GT elements plus three elements in each source group, seven verifier pairings and target-group exponentiations. Theorem 3 states algebraic-adversary soundness under q-ASDBP and 2q-SDH. These are additional premises and objects. Its table is not a direct prefix-protocol interface, nor a lower bound on a specialization with public divisors. No TIPP backend or performance reproduction is claimed here.

The following approach instead evaluates the already derived divisor equation using information that the historical cache contains. It does not introduce a different commitment system. The underlying telescoping identity is elementary; no novelty claim is made for Newton interpolation itself.

## What the cache already contains

For one width-B node, use integer positions 0 through B-1 in a field of characteristic greater than B. Let f_n be the degree-below-B interpolation of its first n permanently completed values, with zero padding after n. Write

```text
Z_j(X) = product_(ell=0..j-1)(X-ell)
Q_j,n  = [(f_n(X)-f_j(X))/Z_j(X)]_1,       1 <= j < n <= B
Q_j,j  = 0 in G1.
```

The numerator vanishes at the first j positions, so this division is exact. There are `B(B-1)/2` proper-prefix points in this triangle. Checkpoints, records, ordinary position witnesses and public parameters are separate objects. This count concerns only the prefix-witness component of the archive.

For a query preserving m completed positions between historical states m and n, define F=f_n-f_m. For every 1 <= j <= m, subtract two cache entries:

```text
Q_j,n - Q_j,m = [F(X)/Z_j(X)]_1.                    (1)
```

The two f_j terms cancel. The entry Q_m,m is the known identity and needs no stored slot. This compatibility is essential: independently supplied quotient points for unrelated polynomial pairs do not automatically supply (1). In the honest completed-child archive the intermediate states are already the same permanent prefixes. Query frequency is irrelevant; every proper historical m,n pair has the required entries.

## Telescoping the higher-degree message

Fix t outside 0 through m-1. The exact polynomial identity

```text
(Z_m(X)-Z_m(t))/(X-t)
  = sum_(j=1..m) Z_(j-1)(t) product_(ell=j..m-1)(X-ell)       (2)
```

follows by telescoping the two products, replacing one factor at a time. Since `F=Z_m q_m,n`, divide (2) by Z_m(t) and multiply by q_m,n:

```text
q_m,n(X) (Z_m(X)-Z_m(t)) / (Z_m(t)(X-t))
  = sum_(j=1..m) [Z_(j-1)(t)/Z_m(t)] F(X)/Z_j(X).           (3)
```

The scalar coefficient on the right is

```text
w_j(t) = 1 / product_(ell=j-1..m-1)(t-ell).
```

For k claims, with old/new lengths m_i,n_i and their respective coherent caches, use the same ordered public-coin protocol as in the divisor note:

1. Fix all claims and sample nonzero r.
2. Send `D=sum_i r^i Q_(m_i,n_i)`.
3. Sample t outside 0 through `max_i(m_i)-1`.
4. Send `Pi=sum_i sum_(j=1..m_i) r^i w_j(t) (Q_(j,n_i)-Q_(j,m_i))`.

By (1)–(3), this is exactly the higher-degree message from the earlier note. The verifier sets

```text
E = sum_i r^i/Z_(m_i)(t) (C_(n_i)-C_(m_i)) - D
```

and checks `e(E+t Pi,g2) e(-Pi,tau-g2)=1`. The construction needs neither polynomial coefficients nor shifted quotient points during the query. Different node widths can share this equation when they use compatible powers and a common degree bound. The implementation includes such a mixed-width check.

The identity also works for any fixed ordered distinct field points, replacing ell with the corresponding domain point. The implementation and measured divisor recurrence use the integer domain only.

## Cost and security implications

Let mu=max_i m_i and s=sum_i m_i. Batch-invert the mu denominators `t-ell`, then accumulate their suffix products separately for each claim. The scalar work is O(mu+s). The prover computes at most s group differences, batch-normalizes them, and performs an s-point MSM for Pi, in addition to the k-point MSM for D. It reads `2s-k` nontrivial cache entries for Pi: one old entry per j<m_i and one new entry per j<=m_i. Temporary point and scalar arrays have O(s) entries.

The direct verifier computes all needed divisor values with one prefix-product recurrence in O(mu+k) field operations. It then accumulates the 2k old/new commitments and Pi, and uses two pairing terms. A short group proof has therefore not made total verification or proving independent of the prefix lengths.

No new retained witness table is needed. For comparison, the literal shifted table from the earlier note has

```text
sum_(m=1..B-1) m(B-m) = B(B-1)(B+1)/6 points.
```

At B=16 these two representations have 120 versus 680 points; at B=64 they have 2,016 versus 43,680 points. Their compressed BLS12-381 payloads are respectively 5,760 versus 32,640 bytes, and 96,768 versus 2,096,640 bytes. The shifted table was a proposed representation, not a table removed from the ATS implementation. The existing triangle is still quadratic within a node.

The earlier span argument remains correct: the divided differences need m polynomial directions in its restricted representation. The cache differences in (1) already supply those directions as nested quotient bases. The argument did not require them to be stored as a new monomial-shift table. This distinction resolves the storage question without resolving online evaluation work.

For the completed-child forest, the new construction changes neither the archive's existing amortized maintenance nor its checkpoint encoding. It changes prefix-message construction from a constant number of lookups per local relation to O(s) work over the requested relations. Since node widths grow, s can greatly exceed the path height. The original O(height) historical query bound cannot be claimed for this aggregator.

The final divisor equation is unchanged, so its conditional algebraic reduction applies with the actual parameter distribution accounted for. This screen makes both G1 and G2 powers through degree M=B-1 available during public preprocessing, and chooses hidden tau outside the integer domain. Accordingly, its computational premise is **two-source power-SRS secret recovery for that conditioned distribution**, together with timely degree-M G1 representations. All derived update points have explicit degree-at-most-M polynomial representations; they do not introduce higher powers.

With mu<p, the interactive false-accept bound for an invalid registered divisibility claim is

```text
Adv_two-source-power-recovery(Bred)
  + (k-1)/(p-1) + (M+mu)/(p-mu).
```

Here Bred is the polynomial-root recovery reduction from the divisor note, now given the additional G2 powers. Its statistical proof is unchanged; its computational assumption must not silently be replaced by the narrower setup of the ordinary-opening experiment. This does not establish the library's standard SBDH disagreement argument under the added aggregation protocol.

The Rust harness draws fresh OS challenges in the required order. Its stored-transcript arithmetic predicate cannot establish where supplied challenges came from. No detached prefix transcript format, log-path composition, checkpoint authentication or byte-to-field security theorem is added. The prior detached *ordinary-opening* verifier is a separate experiment. Passing the checks below does not prove these assumptions or secure the public-seed setup.

## Implementation and validation

The [Rust example](../benchmarks/recursive-compiler/examples/newton_prefix.rs) uses the existing locked arkworks 0.5 dependencies. The root library, earlier examples, manifests and lockfiles are unchanged. It independently builds zero-padded integer-domain node histories and the original prefix triangle.

Public preprocessing derives Lagrange polynomials and the update points `[L_j/Z_m]_1` from coefficient polynomials and monomial powers. Each node insertion updates its current prefix witnesses using these points, freezes the next triangle row, and updates its checkpoint. The cached prover receives only cache references and parsed claims. An independent control retains all f_n coefficient arrays, performs repeated synthetic division to obtain each q_m,n, and constructs the second message by another division at t. Both resulting group messages must match. The control is a straightforward reference, not an optimized external polynomial library.

Three unit tests pass. The first checks all 16 binary histories at width four at each of the six proper historical prefix pairs, producing 96 coefficient/group comparisons and both types of pairing checks. Another checks widths four and eight under verified shared powers. The remaining test covers malformed prefix ranges, zero r, excluded t, malformed/trailing group bytes, an altered final witness and an empty batch. Constant and zero histories are included in the exhaustive cases.

The benchmark has three sequential processes, seeds 2400–2402. Each creates eight histories at each of widths 16 and 64. It measures batches of one and eight claims in four endpoint families: early, middle, late and adjacent near the end. Within an eight-claim batch the new endpoints vary by up to two; old endpoints are clamped to remain proper. All exact endpoints are in the evidence. These are 1,920 completed node insertions, 51,264 stored proper-prefix points, 48 query fixtures and 144 public-coin transcripts. All 288 message-equality checks pass. All 144 aggregate checks and 144 separate batch checks, the latter covering 648 prefix claims, accept; each changed-commitment check rejects.

## Measurements retaining the original lookup baseline

Aggregate proving measures witness reads, scalar weights, differences, normalization and MSMs on already parsed claims. Coefficient proving measures its complete coefficient work and MSMs on the same claims. These prover timers exclude encoding. Verification includes checked compressed decoding. Its reported aggregate total includes both challenge generations, including exclusion checking. The separate-proof baseline uses fresh private coefficients after all received proofs are fixed, groups identical prescribed divisors, and performs one pairing product. The separate query timer includes both cache lookup and proof serialization.

The following eight-claim rows are medians of nine rounds from three processes, in milliseconds. Local totals are medians of per-round proving-plus-verification sums, not sums of column medians. Aggregate totals exclude serialization and network interaction; even with that favorable timing boundary they are larger here. No frequency weighting is applied to these endpoint families.

| Width | Family | Sum of old lengths | Cached prover | Coefficient prover | Aggregate local total | Separate local total |
|---:|:---|---:|---:|---:|---:|---:|
| 16 | early | 8 | 0.744 | 1.108 | 2.800 | 2.674 |
| 16 | middle | 32 | 1.306 | 1.046 | 3.346 | 2.573 |
| 16 | late | 64 | 1.948 | 0.913 | 3.947 | 2.631 |
| 16 | adjacent | 113 | 2.573 | 0.803 | 4.605 | 3.087 |
| 64 | early | 8 | 0.738 | 3.164 | 2.788 | 2.737 |
| 64 | middle | 128 | 2.841 | 2.999 | 4.899 | 2.709 |
| 64 | late | 256 | 4.659 | 2.860 | 6.713 | 2.662 |
| 64 | adjacent | 497 | 7.546 | 2.328 | 9.601 | 3.101 |

The single-claim rows and every raw timing are retained in the [evidence artifact](../benchmarks/newton-prefix-2026-09-10.json). Their cached aggregation proving medians range from 0.142 to 1.609 ms. In contrast, fetching and encoding the original witnesses takes 0.167–0.917 microseconds across all 16 case medians in this hot-memory fixture. These sub-microsecond observations are not a database or service latency claim. Host load is uncontrolled and no confidence interval is inferred, particularly for the small early-prefix differences.

Aggregate verification medians are roughly 1.02–1.08 ms for one claim and 2.01–2.07 ms for eight. The original batch verifier ranges from 1.06–1.11 ms and 2.57–3.10 ms respectively. Both use two pairing terms when all divisors match; the eight-claim adjacent cases use four terms in the original batch verifier after grouping. The measured verification saving does not offset the new prover work in any pooled case median.

The aggregate sends 96 prover bytes and receives 64 challenge bytes, before framing and round trips. Separate witnesses occupy 48k bytes. Both measurements retain the full statement, `4+104k` bytes: each claim includes two u32 lengths and two compressed commitments. Empty and equal-prefix cases are excluded from this proper-divisor protocol and continue to need their separate canonical handling.

The separate verifier is given a pinned table of prescribed divisors, charged at `96(B-1)` bytes for the proper lengths; this includes an entry that can share the tau-G2 point. The aggregate equation needs the generator and tau-G2 only, with a 240-byte generator/G2 payload before width and context metadata. The comparator's table avoids per-query divisor authentication. Neither timer measures the compact authenticated-table interface used by the full ATS candidate.

Setup took 72.91–82.12 ms at width 16 and 2.58–2.62 seconds at width 64. Building the eight value fixtures and histories took 97.37–102.22 ms and 1.51–1.54 seconds respectively. Setup includes straightforward public table derivation through many MSMs; no optimal-setup claim is made. The prefix-update table itself contains another `B(B-1)/2` public G1 points. The harness retains B Lagrange commitments, B-squared Lagrange scalars, B+1 checkpoints per history and `B(B+1)` scalar coefficients per history for the control. Power/divisor payloads and all counts are separate in the artifact. The public power payload counts setup inputs; this implementation drops its G2 monomial vector after deriving the prepared divisor table.

Whole-process maximum resident sets were 10,502,144–11,010,048 bytes, including public parameters, prepared pairing tables, all eight histories, coefficient controls, validation and temporary work. Raw coordinate representations and allocation are larger than compressed payloads. The same M4 Pro/Rust 1.98.1 environment and disabled arkworks parallel features are used. All processes completed successfully. Clippy with warnings denied, Rust 1.85 checking, formatting and the three tests pass.

## What changes in the search

The cubic shifted-cache obstacle was specific to one representation and is now removed for the existing coherent prefix archive. The remaining problem is sharper: compute the random-evaluation combination of nested cached quotients with sufficiently little online work, or replace that relation with a construction whose full costs are better. Neither a constant group-proof size nor a faster comparison against coefficient reconstruction satisfies the objective. The new method remains a research example, and the general-log SOTA and complete-security objectives remain open.

The [fixed-cache coverage follow-up](LINEAR_CACHE_COVERAGE.md) derives an input-count bound for exact polynomial recombination from a cache fixed before the challenge. It uses Vandermonde independence and cell sampling, with exhaustive Rust checks and exact field-size calculations. This is a stronger restriction than the previous rank statement, but it remains specific to that symbolic model and does not establish a universal group-query lower bound.
