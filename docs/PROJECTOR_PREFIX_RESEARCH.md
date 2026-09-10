# Polynomial projectors and historical prefix certificates

Research date: 2026-09-10. This study specializes an additive subvector-proof construction to prefix consistency and zero padding. It gives an explicit algebraic-model disagreement argument, implements dense historical maintenance in Rust, and charges that maintenance before reporting cached query speed. It does not establish the requested general-log SOTA improvement.

## Primary sources and scope

Matteo Campanelli's *Practical Subvector Commitments with Optimal Opening Complexity* appears in [ACNS 2026, Part I](https://link.springer.com/book/10.1007/978-3-032-32560-0). The [author's Rust repository](https://github.com/matteocam/linear-time-svc/tree/ff90ecce2d79ed1fcbc4573eabd0d30030da0753) implements the hSVC construction and variants. Its setup, KZG all-proof generation, scaled openings, commitment, aggregation and verification code were inspected. The unmodified MIT-licensed code is pinned as a dependency at revision `ff90ecce2d79ed1fcbc4573eabd0d30030da0753`; no upstream benchmark numbers are reproduced as local measurements here.

The author's [Theory Days slides](https://binarywhales.com/talks/SVC-Tartu26.pdf) explain the polynomial-product equation and addition of proofs. Selected construction and conclusion pages were read, including visual inspection of PDF pages 144 and 155. Page 155 explicitly identifies the Algebraic Group Model as the current basis for subvector-opening security. The 162-page PDF includes many presentation-build pages. The separate full paper was unavailable in this review. Neither the slides nor the code constitute a full security audit.

The underlying scaled opening and additive aggregation are prior art. Prefix projection, the explicit reduction below, and its historical storage accounting are the subject of this local analysis. No novelty claim is made for simply taking prefix sums of additive proofs.

## The exact polynomial statement

Fix N distinct domain points h_i over a field F and let Z(X)=product_i(X-h_i). Let lambda_i be their Lagrange basis polynomials. In the implementation, N is a power of two, h_i=omega^i and Z(X)=X^N-1. Every vector v has an interpolating polynomial

```text
f_v(X) = sum_(i=0..N-1) v_i lambda_i(X),
deg(f_v) < N.
```

Define the prefix mask H_m=sum_(i<m)lambda_i. In the quotient ring F[X]/(Z), these masks are nested projectors:

```text
H_m^2 = H_m mod Z,
H_m H_n = H_min(m,n) mod Z.
```

This follows by evaluating at every domain point. Since Z has distinct roots, its divisibility is equivalent to vanishing at all those roots. The statement is a polynomial congruence, not an equality of ordinary products away from the domain.

For old and new vectors a,b, consider

```text
f_b H_m - f_a = Z q.                              (1)
```

An integer m in [0,N] satisfies (1) for some polynomial q **if and only if**

```text
b_i = a_i for i<m,
a_i = 0   for i>=m.
```

Indeed, at h_i the left side is b_i-a_i inside the prefix and -a_i outside it. This proves both directions using the factor theorem. Thus (1) preserves the prefix and certifies the old vector's padding. It imposes no padding condition on the new vector. The separate extent equation f_b H_n-f_b=Z q_extent certifies zero entries after its claimed size n.

For an honest log, f_k interpolates the first k record encodings and zeros thereafter. Every old/new pair m<=n satisfies (1), with q of degree at most N-2. The empty mask is zero and the full mask is one. Equal endpoints in the mathematical relation give an extent certificate; a complete log protocol can check root equality for equal-size consistency and authenticate the checkpoint's extent certificate separately.

## Relation to additive point openings

Put c_i=h_i/N on the roots-of-unity domain. Then lambda_i=c_i Z/(X-h_i). For one fixed vector f with value v_i at h_i,

```text
q_i = (f lambda_i-v_i lambda_i)/Z
    = c_i (f-v_i)/(X-h_i).
```

Hence an hSVC point proof is a known scalar multiple of its ordinary KZG opening. Summing over i<m gives

```text
sum_(i<m) q_i = (f H_m-sum_(i<m)v_i lambda_i)/Z.
```

When f=f_n and the archived root at size m commits to the same preserved records, the sum on the right is f_m. The prefix certificate is therefore the sum of the scaled point proofs for the new endpoint. All possible old endpoints for one fixed new endpoint can be cached with a prefix scan over those proofs.

Using additive group notation [x]_1=x g_1 and [x]_2=x g_2, keep C_k=[f_k(tau)]_1. The certificate Q=[q(tau)]_1 is checked through

```text
e(C_n, [H_m(tau)]_2)
    = e(C_m, g_2) e(Q, [Z(tau)]_2).              (2)
```

A point uses

```text
e(C_n-v_i g_1, [lambda_i(tau)]_2)
    = e(Pi_i, [Z(tau)]_2).                     (3)
```

Each proof is one G1 element. The Rust equations use a multi-pairing with one final exponentiation, with three terms for (2) and two for (3). Constant-size equations still require the correct public mask/basis. This implementation stores the entire G2 mask and Lagrange tables. Their linear storage is charged; it is not a constant-state verifier.

## Explicit conditional disagreement reduction

Group equalities alone do not assert polynomial identities. The following local argument states the additional model and hardness assumption needed to connect them.

Assume an algebraic adversary: for every G1 output it supplies coefficients expressing that output as a linear combination of the public G1 setup elements and previous elements with known representations. All public G1 elements here are evaluations of explicitly known polynomials of degree at most N. This includes powers through degree N, Lagrange bases, and the diagonal update polynomials defined below. Require valid prime-order group elements and an admissible setup with tau outside the domain.

Also assume that recovering tau from the **actual two-group power SRS through degree N** is hard. This is a specified power-SRS secret-recovery assumption; it is not a reduction to ordinary discrete log given only g and tau g. All auxiliary parameters must be simulatable from that same SRS using their public polynomial descriptions. Extra same-secret powers, independently supplied group elements, or a different setup distribution require another analysis.

The algebraic representations give polynomials F_m,F_n,Q of degree at most N for two roots and a prefix proof. Acceptance of (2), by nondegeneracy of the pairing, yields

```text
R_prefix(tau)=0,
R_prefix = F_n H_m-F_m-Z Q.
```

Each accepted point opening to v at index i gives a polynomial

```text
R_point = (F-v)lambda_i-Z Pi,
R_point(tau)=0.
```

All these residuals have degree at most 2N. Suppose the accepted prefix certificate accompanies old/new point openings with different values at an index i<m. If all three residual polynomials were identically zero, evaluation at h_i would force F_m(h_i)=F_n(h_i) and both point values to equal that common value. That is a contradiction. At least one computable residual is therefore a nonzero polynomial with tau as a root.

Factor that residual over F, list its field roots, and compare each candidate against the public [tau]_1. This recovers tau in expected polynomial time in N and log|F|. The same argument applies to a false padding claim with an accepted conflicting point opening. Honest construction and polynomial descriptions of every exposed key must be included in the simulation. Coefficients can depend on the observed SRS, so a naive fresh-random-point bound of 2N/|F| is not justified here.

This supplies a conditional algebraic-model disagreement theorem for the stated interface. It does not remove the model restriction identified by the author, establish a concrete security level for this SRS distribution, or prove an untrusted Rust verifier. Extending it to a deployed log also requires record-encoding security, parameter and log identities, authenticated lengths and roots, canonical decoding, extent handling, and capacity transitions. The prototype supplies none of that protocol boundary. Availability and freshness are separate properties.

## Dense maintenance from a linear public key

An append at index j changes f by delta lambda_j. The scaled point witness q_i changes by delta K_ij, where

```text
K_ij = lambda_i lambda_j/Z                        if i!=j,
K_ii = (lambda_i^2-lambda_i)/Z.
```

The off-diagonal polynomial has the public-basis expression

```text
K_ij = (c_j lambda_i-c_i lambda_j)/(h_i-h_j).
```

This follows by partial fractions; the sign is fixed by subtracting 1/(X-h_j) from 1/(X-h_i). The diagonal is c_i(lambda_i-1)/(X-h_i), another polynomial of degree at most N-2. Its G1 encoding can be precomputed. No N-by-N public table is necessary for these updates.

The Rust updater batch-inverts the nonzero h_i-h_j differences, uses two G1 scalar multiplications for each off-diagonal correction and one for the diagonal, then rebuilds all prefix sums. It maintains all N point proofs, including currently padded positions. This costs O(N) field/group work per append at fixed capacity. It then copies the current cache into the historical archive. The arithmetic is independent of which positions will later be queried.

For one endpoint n, the retained cache has N point proofs and n+1 prefix proofs. Building one from scratch using the author's FFT path takes O(N log N) group/scalar work, followed by O(N) scaling and prefix-scan work. A cached prefix query takes O(1) lookup work; summing its already-preprocessed points takes O(m) group additions. Neither count includes rebuilding the endpoint cache.

Keeping this implementation's caches at every endpoint 0 through N stores exactly

```text
N(N+1) + (N+1)(N+2)/2 = (N+1)(3N+2)/2
```

G1 elements. Dropping padded point proofs from historical copies would reduce the constant but still leave quadratic storage. The active cache, N+1 roots, input records, public keys and temporaries are additional. Total dense maintenance across N appends is quadratic group work. This is an accounting result for the implemented archive, not a lower bound for all possible shared representations.

The retained public group payload in this screen is 336N+336 bytes: three G1 arrays totaling 3N+1 elements and two G2 arrays plus constants totaling 2N+3 elements. It includes all masks, Lagrange bases, diagonal updates and the ordinary power array. Field metadata, vector headers, limb/coordinate representations and allocation are not included in that encoding count.

Projector algebra also does not grant a cheap proof-composition operation. For m<=n, H_m H_n-H_m is divisible by Z. Substituting this identity into two prefix relations gives a composition formula containing products of a proof polynomial with H_m and a committed polynomial with that mask quotient. Ordinary group additions cannot compute those products from their encodings. A separate primitive or algorithm would be needed.

## Rust conformance and experiment

The [standalone crate](../benchmarks/projector-prefix/README.md) pins the author's Rust code and adds the projector equations, public-key dense updates, complete historical retention and independent coefficient checks. The root ATS manifest and library are unchanged. Setup uses the upstream public-seed trapdoor fixture. Subsequent proving functions receive public group material only, but this does not constitute a secure ceremony or verified erasure.

The small test covers all 16 binary vectors at capacity four and every historical endpoint. It compares every incrementally maintained cache with an independently rebuilt FFT cache. It checks 240 prefix certificates against schoolbook polynomial multiplication and exact division by X^N-1, plus 160 point pairing equations. For each prefix it also changes every old coordinate and every new coordinate, checking the exact remainder conditions: all old-coordinate changes violate projection, while new changes outside the preserved prefix are allowed. These are 1,920 polynomial remainder checks, not hardness evidence.

The timed runner stores all historical caches and records each append's root cost, dense cache update and historical copy. At two endpoints it reconstructs the complete cache using the upstream FFT method and compares all points and prefix sums. Eight old/new queries have independently computed quotient commitments before timing. Each query compares three alternating batches of 64 warm-cache lookups with scans of the same preprocessed point proofs. Tiny lookup measurements therefore amortize timer cost and are not cold-storage latency. Prefix equation checks are timed separately; three historical point checks are also recorded.

The [complete artifact](../benchmarks/projector-prefix-2026-09-10.json) contains the processes, observations, commands, upstream revision and source fingerprints. No static aggregation timing is presented as end-to-end log performance.

Nine successful processes use capacities 16, 64 and 256 and public seeds 1600–1602. They include 1,008 appends, 216 paired query batches, 216 prefix equation checks, 72 independent polynomial checks and 27 point equation checks. At 18 rebuilt endpoints, all 2,016 point proofs and 1,530 prefix proofs match. The middle repetition reverses capacity order. The machine is an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2 and Rust 1.98.1. Parallel features and extra compiler flags are disabled. Host load is uncontrolled, all observations are retained and no confidence interval is asserted. The separate capacity-16, seed-1599 pilot is excluded.

Append figures below are medians of the three process means; the observed maximum is over every append at that capacity. Setup figures are medians of process totals. Neither the observed maximum nor these small capacities establish an asymptotic worst-case latency bound.

| Capacity | Setup, ms | Root only, ms/append | Root, dense update and history copy, ms/append | Observed maximum, ms | Historical proof encoding, bytes | Whole-process peak RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 18.447 | 0.101 | 3.035 | 3.188 | 20,400 | 2.953–2.969 |
| 64 | 76.616 | 0.102 | 12.133 | 13.372 | 302,640 | 4.094–4.281 |
| 256 | 325.370 | 0.102 | 48.379 | 53.253 | 4,749,360 | 15.703–15.906 |

The large gap between root-only and complete append time is the cost that a root-only benchmark would omit. Public group payload is 5,712, 21,840 and 86,352 bytes. The separate active cache is 1,584, 6,192 and 24,624 encoded bytes; root archives occupy 816, 3,120 and 12,336 bytes. Inputs occupy 32N field-encoding bytes. Peak RSS includes all those objects, their actual Rust representations, setup generation, validation and reference rebuilding.

Selected nontrivial prefix queries are shown below. Figures are medians of the three process medians. The scan consumes already-preprocessed point proofs; it does not regenerate them.

| Capacity | Old / new size | Addition scan, microseconds | Prefix equation, milliseconds |
| ---: | ---: | ---: | ---: |
| 16 | 7 / 8 | 5.039 | 0.930 |
| 16 | 15 / 16 | 7.396 | 0.923 |
| 64 | 31 / 32 | 11.933 | 0.963 |
| 64 | 63 / 64 | 20.529 | 0.916 |
| 256 | 127 / 128 | 38.204 | 0.964 |
| 256 | 255 / 256 | 71.508 | 0.954 |

The precomputed lookups return the same proof. Their few-nanosecond per-iteration results come from repeatedly copying a small cache-resident object in batches; they should not be read as service latency or a robust fine-grained timing claim. Prefix equation work dominates both local query methods. Empty and full-mask boundary cases have different pairing work in the implementation and are retained separately in the artifact.

Release conformance testing, Clippy with warnings denied, Rust 1.85 checking and formatting pass. The first lint run identified a test-loop style issue and the first MSRV check reported an unused-result warning; both were corrected before the measured release build. No benchmark samples came from those earlier source states.

This route has a clearer finite-field prefix relation and much smaller arithmetic proof encodings than the earlier integer screen. The two experiments use different assumptions and setups, so that is not a matched security/performance comparison. The dense archive is still quadratic, its append work is linear in capacity, and its security argument retains an explicit algebraic restriction. A shared history representation and stronger foundations are still required for the requested result.

The subsequent [coset-block study](SPARSE_BLOCK_PROJECTORS.md) derives one such shared representation and implements it in a separate Rust example. Completed field polynomials and reusable public bases remove the quadratic historical proof table while preserving the same quotient equations. A further public Cauchy reference achieves the same MSM input counts without that block archive or extra group bases, substantially weakening the blocks' practical motivation. All methods still have linear-size query MSMs. The resulting tradeoffs do not resolve the general-log objective.
