# Geometric prefix checks and interpolation extraction

Research date: 2026-09-10. Starting from the coefficient commitment equations, a geometric-series identity gives a prefix check with one G1 response and two pairing terms. Its local interactive prefix-disagreement reduction uses interpolation of accepted group responses, without the Algebraic Group Model restriction of the [monomial-prefix study](COEFFICIENT_PREFIX.md). It uses that study's explicitly specified punctured-power assumption and classical rewinding. It does not establish an unconditional guarantee, detached protocol or general-log SOTA result.

The [Rust experiment](../benchmarks/recursive-compiler/examples/geometric_prefix.rs) checks the polynomial identity, builds complete local histories, interpolates accepted responses and measures the arithmetic. The root library and existing protocols are unchanged. This is a construction study from the equations; no priority or novelty claim is made for the geometric-series or interpolation ingredients.

## Setup and the two-position shift

Use prime-order source groups G1 and G2, target group GT and a nondegenerate asymmetric pairing. Write `P_k=[tau^k]_1` and `A_k=[tau^k]_2`. Choose polynomially bounded q with 3q<p, as in the earlier coefficient study. Let tau be uniform in F_p*, and use the same explicit public distribution:

```text
G1: P_0,...,P_(2q), excluding P_(q+1);
G2: A_0,...,A_q;
H = [tau^(q+1)]_1 is the unavailable target;
T = e(P_1,A_q) = e(H,A_0).
```

The computational assumption is that recovering H from these exact arrays is infeasible. This is not plain discrete-log hardness. Complete same-secret G1 powers exposing H, or differently punctured arrays exposing it, invalidate the premise. Prime-order membership, correctly generated parameters and absence of such disclosures are required. Algebraic consistency checks do not establish secrecy or ceremony provenance.

Choose local width `B<=q-1` and commit to

```text
F_n(X) = sum_(j=0..n-1) v_j X^(j+2),
C_n = [F_n(tau)]_1.
```

The X^2 shift is deliberate. Every commitment power j+2 is at most q, so it avoids the hole. An ordinary position witness is

```text
W_i,n = sum_(j<n, j!=i) v_j P_(q+1-i+j),
e(C_n,A_(q-1-i)) = e(W_i,n,A_0) T^v_i.
```

Every ordinary witness exponent is available. Two conflicting accepted values under the same commitment and position recover H by subtracting the witnesses and dividing by the scalar value difference, as in the earlier binding calculation. This ordinary binding game needs no algebraic-output model.

Compared with committing to X^(j+1), the additional shift lets the geometric verifier use A_q rather than requesting A_(q+1). Choosing q=B+1 is sufficient; no larger G2 distribution or public copy of the missing G1 power is introduced.

## Interactive proper-prefix relation

Fix the complete statement `(parameters,m,n,C_old,C_new)` with `0<m<n<=B`. Set D=C_new-C_old. The verifier then samples a uniform scalar r from F_p excluding tau. This exclusion is publicly checkable by testing `A_1-r A_0 != 0`; the verifier does not need to know tau. Zero is an allowed challenge. The prover replies with one G1 point W.

Define the public polynomial and corresponding public G2 combination

```text
a_r(X) = sum_(i=0..m-1) r^i X^(q-1-i),
(X-r) a_r(X) = X^q - r^m X^(q-m),
A(r) = sum_(i=0..m-1) r^i A_(q-1-i).
```

For an honest extension, the first m coefficients of D are zero. Its response can be obtained from the already retained ordinary histories:

```text
W(r) = sum_(i=0..m-1) r^i (W_i,n-W_i,m).
```

Each parenthesized point is a zero opening of D at coefficient position i. Its expanded polynomial uses only powers q+2 through q+n, avoiding the missing exponent. Equivalently, for

```text
S(X) = sum_(j=m..n-1) v_j X^(j-m),
G_m(X,r) = sum_(i=0..m-1) r^i X^(m-1-i),
```

the response polynomial is `X^(q+2) S(X) G_m(X,r)`. The exact identity

```text
(X-r) W(X,r) = (F_n(X)-F_m(X)) (X^q-r^m X^(q-m))
```

gives the compact verification equation

```text
e(D, A_q-r^m A_(q-m)) = e(W, A_1-r A_0).                 (1)
```

The verifier computes r^m by binary exponentiation and combines two pairs of G2 points. It does not construct the m-point combination A(r). Thus it uses O(log m) field multiplications, constant group arithmetic and two pairing terms, with a pinned linear-size G2 table. The number of pairing terms alone is not the full verifier cost.

The exclusion r!=tau is essential: at r=tau both G2 sides of (1) vanish. It is checked explicitly. Empty and equal prefixes are outside this proper-prefix experiment; a complete protocol must retain their canonical endpoint and equality handling.

## Extraction from accepted responses without AGM

Fix any same statement D,m and take m accepting responses `(r_l,W_l)` with distinct allowed challenges. These responses need not have known polynomial representations. Since tau-r_l is nonzero, bilinearity and prime-order nondegeneracy turn (1) into

```text
e(D,A(r_l)) = e(W_l,A_0).                               (2)
```

Let `V[l,i]=r_l^i` for 0<=l,i<m. Its Vandermonde determinant is nonzero. For every position i<m, set

```text
Y_i = sum_l (V^(-1))[i,l] W_l.
```

Combining (2) with those public scalar weights gives

```text
e(Y_i,A_0) = e(D,A_(q-1-i)).                            (3)
```

Thus Y_i is a valid zero opening of D at every old position. Interpolation acts directly on the adversary's group points; the reduction never extracts their discrete logarithms or coefficient representations.

Now suppose the adversary also gives accepted endpoint openings at some i<m with values v_old!=v_new and witnesses U_old,U_new. The position and these openings may be chosen after seeing the challenge. Write `delta=v_new-v_old`. Subtracting their opening equations and applying (3) yields

```text
e(Y_i-(U_new-U_old),A_0) = T^delta,
H = (Y_i-U_new+U_old)/delta.
```

This recovers the unavailable G1 power and contradicts the specified assumption. Only the interpolation row for the conflicting position is needed; the reduction need not form all m extracted group points.

## From interaction success to enough distinct responses

The local game fixes m, n and the two commitments before the verifier's challenge. A winning response contains (1), two valid endpoint openings, an old position and unequal values. These conditions are publicly checkable. The reduction may rewind a classical prover to its saved state immediately before it receives r, using fresh subsequent coins. It preserves that first-stage statement and all prior state.

Let `K=p-1`, `alpha=(m-1)/K` and let the adversary win with probability at least epsilon>0, including setup and first-stage randomness. Assume `epsilon>=4 alpha`; for m=1 this threshold is zero. Let epsilon_s be its conditional winning probability at saved state s. States with `epsilon_s>=epsilon/2` occur with probability at least epsilon/2.

At such a state, after collecting at most m-1 distinct winning challenges, excluding repeats removes at most alpha from the next attempt's winning probability. Each next distinct winning response therefore arrives with probability at least

```text
epsilon/2-alpha >= epsilon/4.
```

Expected attempts to collect m distinct responses are at most `4m/epsilon`. Truncating after `ceil(8m/epsilon)` attempts succeeds with probability at least one half at a good saved state, by Markov's inequality. The reduction therefore recovers H with probability at least epsilon/4, using the stated rewind budget plus public verification and polynomial-time interpolation. A known nonnegligible lower bound on epsilon suffices for choosing the budget. The statement concerns polynomially bounded q and m, as required for an efficient reduction over the supplied power arrays.

For a game allowing adaptive m<=B-1, use `(B-2)/(p-1)` in the threshold and B-1 in the attempt budget. The interpolation at a fixed saved state still uses its actual m. No bound is obtained by treating adaptively selected coefficients as a random polynomial. The argument depends on classical rewinding, the exact missing-power assumption and prime-order pairing algebra, without an AGM premise.

This is an interactive local disagreement theorem. It is not a proof that hashes of transcripts provide the same challenges. A detached transform would need its own random-oracle/forking argument, exact encoding, challenge binding, retry rules and adversarial-query accounting. Nor does the local theorem automatically supply a full-log protocol, concurrent-session theorem, checkpoint authentication, padding/extent knowledge or implementation verification. The Rust stored-transcript predicate verifies an equation; it cannot prove when a challenge was sampled.

## History costs and the direct monomial comparison

The geometric prover reads two ordinary witness points per preserved position, subtracts them, normalizes the differences and computes an m-point MSM with weights 1,r,...,r^(m-1). Its cost is O(m) group work and O(m) temporary storage. This would replace the completed-child forest's constant number of local prefix lookups with width-dependent work. Across a path, the corresponding sum of old prefix lengths cannot be replaced by the height.

At a full width-B node, the geometric representation needs B+1 commitments and B(B+1)/2 historical ordinary witnesses; no separate prefix triangle is needed for this response. It uses a B-entry working row before the node fills. The public arrays contain 2q G1 and q+1 G2 points, with q=B+1 in the experiment. These counts are favorable components compared with quadratic public update tables and an additional prefix triangle, but they do not establish a better full log: prover/query costs, verifier tables, capacity and record storage all remain charged.

The experiment also retains monomial quotients as a comparison control. Under the X^2 convention their proper-prefix equation is

```text
e(D,A_0) = e(Q,A_(m+2)),
Q = [sum_(j=m..n-1) v_j X^(j-m)]_1.
```

The earlier monomial argument's AGM restriction still applies to this control; the new interpolation reduction is not asserted for it. Its cached proof is a lookup and its verifier uses two pairing terms with a table lookup. Both messages have one G1 element. The benchmark compares the actual cost of the new interactive reduction's equation against this cheaper local control; it does not compare them as interchangeable security guarantees.

The control adds B(B-1)/2 proper historical monomial quotients plus B dummy identity slots. It is retained and included in setup/history memory and insertion timings. The experiment does not claim to have removed those points from the root library or to have implemented a new forest. Raw values are retained for a separate coefficient-level response calculation.

An equivalent four-term implementation expands (1), placing the challenge scalars on G1 points and using A_q, A_(q-m), A_1 and A_0 as pairing arguments. It retains three prepared fixed points and prepares A_(q-m) during verification. Both forms perform the same shape, subgroup, encoding and denominator checks. This is an arithmetic comparison of the same equation, not another proof system.

## Rust validation and measurement scope

The finite polynomial test checks the exact identity at all proper pairs for widths 4, 16 and 64 and four challenges including zero: 8,568 coefficient-array equalities. The group test checks all 16 binary width-four histories, all six proper prefix pairs and m distinct challenges for each pair. It compares cached responses with direct coefficient commitments, verifies both pairing forms and reconstructs every old zero opening by interpolation. These are 160 response/control comparisons and 160 extracted-opening comparisons, with their pairing checks. It also checks all 160 historical ordinary openings and all 96 monomial controls. Zero and constant histories are included.

Other checks reject invalid endpoint ranges, changed response points, truncated/trailing encodings and a setup containing a point in the required hole. A private malformed-key fixture exercises the explicit zero-denominator rejection. These are local defensive conformance checks; they do not simulate a successful cryptographic adversary or establish the hardness premise.

An independent [Rust scalar model](../benchmarks/recursive-compiler/examples/geometric_prefix_model.rs) exhausts all 16 nonzero setup scalars and all 17 commitment-difference scalars over F_17, for m=1,2,3. It checks all distinct allowed challenge subsets, rather than only histories generated by the prover. All 13,056 geometric equations, 189,312 transcript sets and 526,592 interpolated coefficient identities agree. This checks finite pairing-exponent algebra, not security in a small group.

Each measured process uses widths 16 and 64, complete node histories, four endpoint families and three rounds per family. A statement is fixed before each challenge is sampled from fresh OS randomness. Proving and verification are timed separately; verification includes checked compressed proof decoding and statement point validation. Proving excludes encoding, network transfer and round trips. Challenge generation, including its statement/denominator checks, is charged separately. The direct coefficient control uses a straightforward nested coefficient expansion, not an optimized convolution implementation.

The experiment additionally obtains width/2 distinct accepted transcripts at one fixed statement and reconstructs three selected zero openings from them using only public challenge scalars and group points. It compares the resulting points with the ordinary-history differences. This checks the extraction identity on honest accepted transcripts, not the success probability or efficiency of extracting from a malicious prover.

The explicit interpolation helper uses naive Lagrange-polynomial construction and O(m^3) field operations for one selected coefficient, followed by an m-point MSM. It is outside the query timers and is not an optimized extraction implementation. The reduction only requires polynomial-time interpolation; its rewind cost is stated separately above.

The setup is generated from public fixture seeds and is insecure for deployment. Setup timing includes punctured-power generation, deterministic algebraic consistency validation, key cloning and three fixed G2 preparations. The prefix verifier retains q+1 G2 points; it is not a constant-size verifier key. Whole-process RSS also includes both history representations, controls and temporary measurements.

## Measured results and unresolved comparison

The [evidence artifact](../benchmarks/geometric-prefix-2026-09-10.json) contains three sequential processes with seeds 2700–2702, reversing the width and verifier-variant order in the middle process. Each table entry below is a pooled median of nine rounds for the specified endpoint family, in milliseconds. Local totals include challenge generation, cached proving and the two-term verifier; they are medians of per-round sums. They exclude encoding the geometric response and network round trips. Host load is uncontrolled and no confidence interval is inferred.

| Width | Old → new | Cached prover | Coefficient control | Two-term verifier | Four-term verifier | Geometric local total | Monomial verifier |
|---:|:---|---:|---:|---:|---:|---:|---:|
| 16 | 1 → 16 | 0.017 | 0.555 | 1.427 | 1.453 | 1.775 | 0.818 |
| 16 | 8 → 16 | 0.367 | 0.563 | 1.440 | 1.502 | 2.139 | 0.833 |
| 16 | 15 → 16 | 0.552 | 0.554 | 1.413 | 1.455 | 2.266 | 0.837 |
| 16 | 4 → 8 | 0.240 | 0.354 | 1.416 | 1.472 | 1.994 | 0.826 |
| 64 | 1 → 64 | 0.019 | 1.609 | 1.468 | 1.465 | 1.823 | 0.828 |
| 64 | 32 → 64 | 0.979 | 1.591 | 1.458 | 1.497 | 2.732 | 0.839 |
| 64 | 63 → 64 | 1.599 | 1.569 | 1.467 | 1.482 | 3.384 | 0.848 |
| 64 | 16 → 32 | 0.566 | 0.944 | 1.416 | 1.455 | 2.315 | 0.836 |

The four-term form does not consistently improve verification. Cached geometric proving is cheaper than direct coefficient reconstruction for short preserved prefixes, but that comparison does not remove the O(m) work. The monomial cache's query-and-serialization medians are 0.125–0.500 microseconds, close to timer/call overhead; they are not service latency estimates. Its local total remains lower in every measured family, while retaining its different AGM security scope. Challenge generation adds about 0.32–0.33 ms because it also validates the statement points and checks the excluded setup scalar.

Both local responses contain 48 prover bytes. The geometric protocol additionally sends a 32-byte verifier challenge and requires the appropriate interaction order. The statement also contains two commitments (96 compressed bytes), two endpoint lengths and the parameter identity. The experiment uses typed statements and implements no complete statement wire encoding. A response's 48 bytes must not be presented as a complete CT proof.

Across the six node fixtures, all 240 independent commitment checks, 72 response/control comparisons, 144 measured geometric verifications, 72 monomial verifications and 120 additional interpolation-transcript verifications pass. The resulting 18 selected zero-opening points match their historical witness differences. The three group/polynomial unit tests, the exhaustive scalar-model test, Clippy with warnings denied, Rust 1.85 checks and formatting pass. No root-library tests were rerun for these isolated examples; the library is unchanged.

At width 16 the measured node retains 17 commitments, 136 ordinary history points and 136 monomial comparison slots, including 16 dummy identities. At width 64 these counts are 65, 2,080 and 2,080, including 64 dummy identities. The proper monomial quotient counts are 120 and 2,016. The final working rows are dropped. Removing the comparison-only monomial cache would change these counts, but that is not a measured full-log storage reduction.

Public setup takes 47.26–54.19 ms at width 16 and 184.91–193.60 ms at width 64. Its punctured arrays contain respectively 34/18 and 130/66 G1/G2 points. The verifier also retains a cloned G2 array and three prepared fixed points. Building both complete history caches takes 35.26–36.72 ms and 577.52–588.02 ms respectively; these insertion totals include the monomial control and are not geometric-only append measurements. Whole-process maximum resident sets are 4,358,144–4,521,984 bytes on the M4 Pro/macOS 26.6.2 host with Rust 1.98.1. Source fingerprints and all raw samples are in the artifact; complete group transcripts are not retained for offline cryptographic replay.

The useful mathematical result is the interpolation extraction for a changed interactive protocol. It does not establish the earlier monomial equation against unrestricted adversaries. The measured candidate still has width-dependent historical proving, a linear verifier table and millisecond verification, without a detached or complete CT composition. It does not satisfy the combined theoretical and practical SOTA objective.

## Detached follow-up

The [detached geometric-prefix study](DETACHED_GEOMETRIC_PREFIX.md) subsequently specifies a single SHA-512 transcript, accounts for biased field reduction and derives a classical random-oracle reduction using saved query states. Its new Rust experiment preserves the earlier files and measures detached verification. This extends the local security argument beyond the interactive interface without changing this artifact's scope or removing the O(m) prover cost.
