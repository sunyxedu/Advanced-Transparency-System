# Cached KZG openings: public-coin aggregation and conditional soundness

Research date: 2026-09-10. The [earlier aggregation note](AGGREGATION_RESEARCH.md) derived a way to combine ordinary KZG witnesses without rereading their polynomials, but left the soundness step open. This follow-up proves a scoped, two-challenge statement under an explicit algebraic-adversary model and power-SRS secret-recovery assumption. It implements the calculation in Rust and measures it against coefficient-based construction and batch verification of separate openings.

**This is a primitive experiment, not a new general transparency log or an established SOTA result.** The analyzed interaction is not a detached Fiat–Shamir proof. It does not compress the forest's prefix-divisibility witnesses, remove intermediate path commitments, or reduce the cost of maintaining its historical opening cache.

## Why revisit this route

[Feist's random-evaluation multiproof](https://dankradfeist.de/ethereum/2021/06/18/pcs-multiproofs.html) provides the established two-message algebraic framework. Its generic discussion assumes polynomial access. The specialization below uses the particular quotient representation of KZG witnesses to implement both messages from cached group elements. The scheme and the existing repository identity are prior ingredients; neither the experiment nor the proof below establishes novelty.

Recent IPA results do not make the alternative costs disappear. Dietz and Giunta's [CRYPTO 2026 publisher abstract](https://link.springer.com/chapter/10.1007/978-3-032-35367-2_8) reports a lower bound for public-coin accumulator proofs in Maurer's pairing-free generic-group model: constant commitments require either logarithmically many proof group elements or near-linear overall proof length. The full paper was not available in this review. This statement must not be generalized to pairings, arbitrary hash-and-group combinations, or all transparency logs.

The [Cougar authors' repository](https://github.com/Cryptology-Algorithm-Lab/Cougar/tree/59442f4ebe84da9df96096c27e032e19c8274f3e) was inspected at its May 2024 revision, including setup, test driver and the nested Leopard verifier. Its implementation uses Grumpkin/BN254 and extra proof machinery. The authors' [raw results](https://github.com/Cryptology-Algorithm-Lab/Cougar/blob/59442f4ebe84da9df96096c27e032e19c8274f3e/RawData/exp_CP_single.txt) start with a 50,144-byte proof for their 2^10 fixture. These are upstream measurements, not local measurements or a reproduction of the 2026 journal version. No Cougar code was built or added to ATS.

Zhou et al.'s [2025 open-access IPA paper](https://link.springer.com/article/10.1186/s42400-024-00304-x) has a different tradeoff: O(sqrt(log N)) communication, O(sqrt(log N) 2^sqrt(log N)) verifier work and O(N 2^sqrt(log N)) prover work. Its final construction uses a trusted, universally updatable setup. Theorem 3 explicitly invokes the algebraic group model, PW-Find-Rep, double-pairing and q-SDH assumptions. Its setup, complexity and final-theorem sections were read, and PDF pages 2, 12 and 13 were visually checked. The verifier bound is superpolylogarithmic. These results motivate careful accounting; they do not supply a fast arbitrary-history prover for ATS.

## Exact messages from cached witnesses

Work over a prime field F_p with prime-order pairing groups. Let `[a]_1` mean a G1 generator multiplied by a, and let the trusted public parameters contain `[tau^j]_1` for 0 <= j <= M, together with `[1]_2` and `[tau]_2`. Assume M >= 1.

The fixed batch consists of k claims `(C_i,z_i,y_i)`, indexed from zero, where `C_i=[f_i(tau)]_1` and deg(f_i) <= M. Query points may repeat. An honest server already has ordinary witnesses

```text
q_i(X) = (f_i(X)-y_i)/(X-z_i),
P_i = [q_i(tau)]_1.
```

The protocol has the following order:

1. Fix the complete ordered claim batch. The verifier samples uniform nonzero r.
2. The prover sends `D=sum_i r^i P_i`. After D is fixed, the verifier samples uniform t outside the set of query points.
3. The prover sends `Pi=sum_i r^i/(t-z_i) P_i`.
4. The verifier computes `E=sum_i r^i/(t-z_i)(C_i-y_i[1]_1)-D` and checks `e(E,[1]_2)=e(Pi,[tau-t]_2)`.

Correctness follows from the polynomial identity

```text
sum_i r^i/(t-z_i)(f_i(X)-y_i) - sum_i r^i q_i(X)
  = (X-t) sum_i r^i/(t-z_i) q_i(X).
```

Both prover messages therefore require only the cached P_i and public scalars. The prover does not need tau, f_i coefficients, or a new opening oracle. The equation can use the fixed prepared G2 points by checking the product of pairings on `E+t*Pi` and `-Pi`.

This does not make the cache free. The P_i must already exist for the requested commitments and positions. The experiment records their initial construction separately. No result here provides a smaller archive of witnesses sufficient for all future batches.

## A conditional one-session theorem

The theorem concerns an algebraic adversary whose G1 messages are supplied with coefficient representations in the given degree-M power basis when those messages are first fixed. In particular, the representations of the C_i precede r, the representation of D precedes t, and the representation of Pi may depend on t. Auxiliary G1 material must also have known representations within the stated degree bound. A different setup or access to additional group encodings requires a separate analysis.

Let the power-SRS recovery problem be recovering uniform nonzero hidden tau from the stated public powers and G2 elements. This is a computational assumption, not a fact established by the tests. Recovering tau would also solve the corresponding strong-Diffie–Hellman problem by choosing a nonzero denominator and computing its inverse; no hardness equivalence is claimed.

Fix a public claim count k and a public upper bound u on the number of distinct query points, with u < p. Suppose at least one registered f_i satisfies `f_i(z_i)!=y_i`. For a one-session algebraic prover, the false-accept probability is bounded by

```text
Adv_power-recovery(B) + (k-1)/(p-1) + (M+u)/(p-u).
```

Here B is the reduction described below, including polynomial root finding. The bound is useful in the usual regime where M and k are small relative to p. With all z_i distinct, the `(k-1)/(p-1)` term can be replaced by zero. This theorem does not remove the algebraic-model restriction or establish a Fiat–Shamir transform.

### First challenge: repeated points require explicit grouping

Define

```text
e_i = f_i(z_i)-y_i,
q_i(X) = (f_i(X)-f_i(z_i))/(X-z_i),
eta_z(r) = sum_(i:z_i=z) e_i r^i.
```

At least one eta_z is a nonzero polynomial of degree at most k-1: select a point bucket containing a nonzero e_i, and use the distinct powers r^i. The probability that all eta_z(r) vanish is therefore at most `(k-1)/(p-1)` for uniform r in F_p*. If every point is distinct, a nonzero bucket is a single nonzero monomial, which never vanishes in F_p*.

Condition on this cancellation event not occurring. Let d(X) be the algebraic representation of D, with degree at most M. Define

```text
A(X) = product_(distinct z) (X-z),
R(X) = A(X) [d(X)-sum_i r^i q_i(X)]
       - sum_(distinct z) eta_z(r) A(X)/(X-z).
```

This is a polynomial of degree at most M+u. At a point z with nonzero eta_z(r),

```text
R(z) = -eta_z(r) A'(z) != 0.
```

The derivative is nonzero because the factors of A are distinct. Consequently R is nonzero regardless of the adversary's choice of D after r. Using a product with repeated factors would obscure this argument; the distinct-point grouping is essential.

### Second challenge and extraction of the setup secret

R is fixed before the independent t challenge. At most M+u allowed field points can be roots of R, so

```text
Pr[R(t)=0] <= (M+u)/(p-u).
```

Outside that event, let b(X), of degree at most M, represent the final Pi and set

```text
S(X) = sum_i r^i/(t-z_i)(f_i(X)-y_i)
       - d(X) - (X-t)b(X).
```

Then `S(t)=-R(t)/A(t)!=0`, so S is a nonzero polynomial of degree at most M+1. Nevertheless, acceptance of the pairing equation implies `S(tau)=0`.

The algebraic reduction knows all coefficients of S. It finds its field roots using an expected polynomial-time finite-field factoring algorithm and selects tau by comparing each root times `[1]_1` with the public `[tau]_1`. Thus acceptance outside the two challenge exceptions solves the stated power-SRS recovery problem. This proves the displayed bound by a union bound.

The proof does not assume that an arbitrary group element comes with a polynomial merely because it passes a pairing equation. The timely algebraic representations are precisely the additional premise that supplies those polynomials. If a second representation of a previously fixed commitment gives a different polynomial, their nonzero difference already gives the same secret-recovery reduction.

For finitely many adaptive sessions with fresh independent verifier coins, apply the conditional challenge argument at each session and union-bound its statistical terms; the reduction can stop at the first accepted nonzero S. This observation still requires the same setup and algebraic premises throughout. It is not a proof for publicly hash-derived challenges.

## What the Rust checks establish

The [F_17 model](../benchmarks/recursive-compiler/examples/aggregation_residual.rs) independently constructs the residual polynomial and compares it with direct rational evaluation. It fixes four families of three quadratic statements, exhausts all 16 nonzero r values and every degree-at-most-two polynomial d, and evaluates at every allowed t.

Across 314,432 residual polynomials, all 4,637,872 rational/polynomial comparisons match. Every nonzero residual has no more roots than its actual degree. The repeated-point families have respectively two and one cancellation choices; the distinct-point invalid family has none. The valid family also checks that an identically zero residual occurs exactly for the correct d. This is a finite algebra model, not a cryptographic security experiment or a proof for all field sizes.

The [BLS12-381 harness](../benchmarks/recursive-compiler/examples/cached_openings.rs) compares cached-group construction with a separate coefficient calculation and synthetic division. It uses degrees 32 and 256, batches of 1, 8 and 64 independent polynomials, and up to four repeated query points. Three processes use fixture seeds 2200–2202; each case has three rounds with fresh OS verifier challenges, giving 18 fixtures and 54 transcripts.

All 54 transcripts have identical cached and coefficient-derived D/Pi points, and all verify after checked compressed decoding. The same rounds verify the separate ordinary openings with fresh private batching coefficients. Changed values, zero r, excluded t and short proof encodings are rejected. A separate test covers constant polynomials with zero witnesses, repeated positions, and canonical input boundaries. No proof-system soundness is inferred from these outcomes.

## Measurements with all statements retained

Each table entry is a median of nine repetitions across three sequential processes. Verification includes checked compressed decoding of every claim and proof point. The aggregate verifier total also charges its two fresh challenge generations; the separate-opening verifier charges fresh private batching coefficients. Both use two prepared G2 points and one final pairing-product check. Group sums are combined into one (k+2)-point MSM for the aggregate verifier, and (2k+1)- and k-point MSMs for the separate-opening verifier.

| Degree M | Claims k | Cached construction | Coefficient construction | Aggregate verifier + coins | Separate-opening batch verifier |
|---:|---:|---:|---:|---:|---:|
| 32 | 1 | 0.155 ms | 1.919 ms | 1.045 ms | 1.111 ms |
| 32 | 8 | 0.749 ms | 1.950 ms | 1.572 ms | 2.442 ms |
| 32 | 64 | 3.098 ms | 2.019 ms | 5.299 ms | 11.027 ms |
| 256 | 1 | 0.154 ms | 8.464 ms | 1.039 ms | 1.091 ms |
| 256 | 8 | 0.740 ms | 8.555 ms | 1.574 ms | 2.433 ms |
| 256 | 64 | 3.147 ms | 9.186 ms | 5.260 ms | 10.946 ms |

The small-degree, large-batch case favors coefficient access. Cached construction is therefore not universally faster. These are two implementations of the same honest messages under the same challenges; the comparator is not claimed to be an optimized external KZG library. For k=1, the original cached ordinary witness already answers the query without aggregation. The ratio against rebuilding from coefficients is not a speedup over that existing lookup.

The aggregate prover sends 96 bytes. The verifier sends two 32-byte challenges, making 160 bytes of protocol payload beyond the statements, before framing. The experiment explicitly transmits each commitment, point and value, so the statement occupies `4+112k` bytes. Separate ordinary witnesses occupy `48k` bytes. For k=1, aggregation increases communication. For a real tree path, some statements can be reconstructed from topology, but the intermediate commitments still need authentication.

Public power/G2 payload is `48(M+1)+192` bytes, and the detached verifier's generator/G2 payload is 240 bytes before context and degree metadata. Setup took 3.56–3.76 ms at degree 32 and 25.69–26.05 ms at degree 256. Creating the 64-polynomial fixture and its ordinary-witness cache took 133.28–135.85 ms and 570.37–593.28 ms respectively. These costs are separate from query timing; they were not avoided.

The experiment retains `48k` bytes of cached witnesses and `32(M+1)k` bytes of polynomial scalar payload for the independent control. Whole-process maximum resident sets were 4,489,216–4,587,520 bytes, including both methods, setup and checks. Prepared pairing tables, allocation and temporary storage are additional to the encoded payload counts. The manifest disables arkworks parallel features; the measured host is Apple M4 Pro with Rust 1.98.1.

Serialization, network round trips, root/path authentication and full historical cache maintenance are outside query timers. The algebraic predicate cannot establish challenge unpredictability or scheduling from an externally supplied stored transcript. The harness is not a production interactive client or a detached noninteractive verifier. Its public-seed trapdoor setup is unsuitable for deployment despite its use of fresh verifier coins.

## Implications for ATS

Once k ordinary witnesses are available, cached aggregation uses two k-point MSMs and O(k) field work. The coefficient control scans O(kM) coefficients and performs degree-sized commitments. Aggregate verification still reads O(k) statements and performs a k-point MSM. A constant-size witness object therefore does not make the complete path proof or verification constant-sized.

This calculation gives a measured way to avoid rereading wide node polynomials during aggregation. It does not improve the completed-child forest's amortized append bound, historical cache size, or O(h) path statement count. Prefix-divisibility equations have varying higher-degree denominators and are not ordinary openings; the two cached sums above do not directly aggregate them.

The remaining requirements are material: a justified noninteractive compilation if detached proofs are required, composition with all log disagreement games under the actual setup, arbitrary historical inclusion and prefix queries, full maintenance accounting, and matched general-log measurements. The current evidence satisfies none of those requirements by implication. The requested SOTA and complete-security objectives remain open.

The [evidence artifact](../benchmarks/cached-openings-2026-09-10.json) records raw results, commands, fingerprints, validation and source scope. Both examples reuse the existing standalone compiler crate's locked dependencies; they add no dependency or backend to the ATS library.

A subsequent [detached-transcript study](DETACHED_OPENING_AGGREGATION.md) gives a direct classical random-oracle argument with the stronger premise that algebraic representations are available at hash queries. Its separate Rust example derives both challenges internally and charges decoding, hashing and proof encoding in prover timings. The [divisor companion](DIVISOR_AGGREGATION.md) derives a prefix generalization and accounts for its additional shifted witnesses and divisor evaluation. Those later results do not change this experiment's public-coin scope or establish a complete log construction.
