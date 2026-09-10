# Sharing historical projector witnesses through coset polynomials

Research date: 2026-09-10. This follow-up replaces the [dense historical proof archive](PROJECTOR_PREFIX_RESEARCH.md) with immutable field polynomials for completed blocks. It derives the public bases and the complete historical prefix equation, implements them in Rust, and compares query construction with polynomial references. A further public Cauchy reference obtains the same MSM input counts without the block archive or its group tables. The proof is the same additive projector certificate throughout. This is an investigation of storage/query tradeoffs, not an established new commitment scheme or a general-log SOTA improvement.

## Why cached openings need complete cost accounting

The new [IRONDICT paper](https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_hafezi.pdf) uses multilinear polynomial commitments for dictionaries. Section 3.1 describes KZH Boolean openings as reading cached arrays, while charging updates to the auxiliary data. The paper assumes an external bulletin board; registration and value updates have different costs. Its evaluation uses k=(log N)/2, BN254 and a server with 144 cores and 1,116 GB RAM. The large configuration reports a setup below 350 GB. Figure 7 separates registration's N field work from batch value-update work. Selected model, PCS, construction and evaluation sections were read, and Figure 7 on PDF page 18 was visually inspected. Its full-version security proofs and implementation were not audited or reproduced here.

For our ordered-log problem, a cached array read must still charge bytes returned, historical retention, parameter storage, and maintenance. An external dictionary bulletin board also does not supply our log construction. These observations motivate the local derivation below; they are not a claimed extension of IRONDICT's security theorem.

## Chronological blocks as algebraic cosets

Let N=2^L and let omega be a primitive N-th root in a field whose characteristic does not divide N. Map chronological position i to

```text
h_i = omega^reverse_L(i),
Z(X) = X^N-1,
lambda_i(X) = (h_i/N) Z(X)/(X-h_i).
```

This is a public permutation of the original domain. Every aligned chronological block B=[s,s+b), b a power of two dividing s, is a multiplicative coset. Its annihilator and complement are

```text
A_B(X) = X^b-a_B,       a_B = h_s^b,
R_B(X) = Z(X)/A_B(X),
w_B = (b/N) a_B.
```

At each point in B, R_B(h_i)=(N/b)/a_B. Outside B, R_B vanishes. Therefore H_B=w_B R_B is the indicator polynomial of B on the domain. For records v_i supported on B, there is a unique polynomial F_B of degree below b such that

```text
f_B = R_B F_B,
F_B(h_i) = w_B v_i              for i in B.
```

For a parent block with children of size d, write their annihilators as X^d-a and X^d+a. The parent annihilator is X^(2d)-a^2. Then

```text
F_parent = (X^d+a) F_left + (X^d-a) F_right.
```

Its low d coefficients are a(F_left-F_right), and its high d coefficients are F_left+F_right. The Rust archive creates a leaf and all newly completed parents after each append. It keeps these polynomials immutable; arbitrary historical queries only use blocks inside their requested endpoint.

At full capacity there are N coefficients at each of L+1 levels, exactly N(L+1) field elements. Each is written once. Total coefficient construction is O(N log N) field work, amortized O(log N) per append, with O(N) work on the final carry. The root independently receives one scalar multiplication and one group addition per append, and every root is retained. Input records and metadata are additional. In this implementation the metadata array is allocated for the maximum capacity even before it fills.

## Public bases for block extents

An individual block's projector quotient is

```text
(f_B H_B-f_B)/Z = F_B E_B,
E_B = (w_B R_B-1)/A_B.
```

E_B is a polynomial because H_B is one throughout B. For a proper dyadic block it has degree N-2b; the full-domain E is zero. Keep public G1 encodings of X^k R_B for 0<=k<b, and X^k E_B for 0<=k<2b. The extra half of the extent basis supports setup recursion even though a query uses only its first b entries.

All bases can be derived from the ordinary monomial SRS without knowing its evaluation secret. The child complement bases follow directly from

```text
R_left  = (X^d+a) R_parent,
R_right = (X^d-a) R_parent.
```

For extents, substitute H_parent=1+A_parent E_parent to obtain

```text
E_left  = (1+(X^d+a)^2 E_parent)/(2a),
E_right = -(1+(X^d-a)^2 E_parent)/(2a).
```

Thus each child basis entry uses three shifted parent extent entries and one monomial entry. At the root the parent extent is zero. The largest shift needed for a child's 2d entries is 4d-1, which fits the parent's 4d-entry extent basis. All nonzero setup polynomials still have degree below N.

The retained complement and extent bases contain exactly N(3L+1) G1 elements: N(L+1) complements, 2NL extents, and no stored root extent. Their construction takes O(N log N) field/group operations. The screen also retains the original fixture parameters and a separately permuted G2 prefix-mask table; their payloads are charged. This public preprocessing is not free, constant-size, or a secure ceremony.

## A disjoint-block quotient without a pair table

Take disjoint dyadic cosets A,B of sizes b>=d. Write their annihilators as X^b-a and X^d-c. Since disjoint cosets have no common root,

```text
t = c^(b/d)-a != 0,
Q = sum_(j=0..b/d-1) c^j X^(b-d-jd),
A_A = A_B Q+t.
```

For any numerator P of degree below b, divide by the smaller binomial:

```text
P = A_B S+T,     degree(T)<d.
```

Then the exact polynomial identity is

```text
P Z/(A_A A_B) = R_A (S-T Q/t) + R_B T/t.       (1)
```

One proves (1) by substituting the binomial division and the displayed Bezout identity. Both coefficient vectors fit the already stored complement bases: degree(S-TQ/t)<b and degree(T/t)<d. Division by X^d-c takes O(b) field work. Multiplying T by the sparse Q also takes O(b): its shifted copies of T occupy disjoint coefficient intervals. No table indexed by pairs of blocks or pairs of historical endpoints is necessary.

## Complete point and prefix construction

Partition [0,n) into disjoint completed blocks. Mark some blocks selected, let S be their union, and put

```text
f_n = sum_B f_B,
H_S = sum_(B selected) H_B,
f_S = sum_(B selected) f_B.
```

Expand (f_n H_S-f_S)/Z. Each selected block contributes its self term F_B E_B. For each unordered pair A,B with at least one selected block, its cross term is (1), with numerator

```text
P = [B selected] w_B F_A + [A selected] w_A F_B.
```

Blocks may have different sizes; the numerator always has degree below their larger size. Accumulate the resulting complement coefficients by block, then perform a single MSM over the complement and selected extent bases. This is an equality of polynomials, including padding, rather than a check only at the setup secret.

For a prefix proof, use dyadic covers of [0,m) and [m,n), selecting the first. The quotient is exactly

```text
(f_n H_m-f_m)/Z.
```

For a point at i<n, cover [0,i), the singleton {i}, and [i+1,n), selecting only the singleton. The quotient becomes

```text
(f_n lambda_i-v_i lambda_i)/Z
    = (h_i/N)(f_n-v_i)/(X-h_i),
```

the same scaled KZG opening as the earlier screen. Splitting around i avoids a separate large-block formula for an inside point.

There are O(log(n+1)) blocks, whose sizes sum to n. Summing O(b+d) across the contributing pairs costs O(n log(n+1)) field work, plus the cover traversal and inversions. Scalar coefficients for repeated appearances of a basis are accumulated before the MSM. The prefix MSM has n+m input terms, except that a selected full-domain extent is omitted; a point MSM has n+1 terms. The implementation retains zero coefficients in those input arrays. This gives O(n) group work at fixed security parameter and O(n) temporary scalar/group arrays. The cover traversal also incurs capacity-dependent integer work. A short cover has not produced a logarithmic-time prover.

## Security and comparison scope

The permutation, complement bases and extent bases are explicit polynomials of degree below N derivable from the existing SRS. They add no higher secret powers. Therefore the preceding conditional [algebraic-model disagreement argument](PROJECTOR_PREFIX_RESEARCH.md#explicit-conditional-disagreement-reduction) applies to these same point and prefix equations under its stated setup, representation and secret-recovery assumptions. This is a witness-construction change; it does not strengthen those assumptions or replace the missing protocol boundary. Proofs remain one G1 element, while authenticated masks require linear public state in this screen. Capacity is fixed in the parameters; no capacity-transition protocol is supplied.

Compared with the dense archive, historical proof storage falls from quadratic group elements to N(L+1) field coefficients plus linear roots. Group append work falls from linear in capacity to constant, while field carry work remains logarithmic amortized. Query computation increases from a cache lookup to linear-size MSMs. Compared with retaining only records and rebuilding one quotient, the block archive and public bases use *more* space. Hash-based reference logs still have linear archives and logarithmic proof construction. None of these tradeoffs establishes the user's requested simultaneous theoretical and measured improvement.

## Rust validation and measurement method

The [Rust example](../benchmarks/projector-prefix/examples/sparse_blocks.rs) and its [block implementation](../benchmarks/projector-prefix/examples/support/blocks.rs) extend the existing standalone crate. Its manifest, lockfile, library and previous benchmark main source are unchanged. The original root ATS crate is also unchanged.

The conformance test compares 108 public basis encodings against independent coefficient polynomials. All 16 binary vectors at capacity four are checked at every historical point and prefix, followed by one non-binary field vector at capacity eight. This totals 285 prefix and 196 point cases. Each proof matches schoolbook multiplication/division and its pairing equation. Prefixes also match the FFT coefficient path; points match direct coefficient division. These finite checks validate implementation identities, not computational hardness.

The measured prefix references are (a) two IFFTs, a wide FFT convolution and one quotient MSM for the requested prefix, and (b) the author's complete FK all-point rebuild followed by aggregation. Point queries compare with one IFFT, synthetic division and a quotient MSM. The requested values and masks are reconstructed inside the reference timings. Candidate timings include fresh covers, cross-term coefficients and the MSM. There is no retained historical proof table in either measured reference.

Every process retains all completed block coefficients, inputs and roots. Setup generation and complete appends are recorded separately. Whole-process RSS includes both candidate and reference material, validation, allocations and their shared fixture; it does not isolate either algorithm's peak memory. Encoded payload counts are consequently reported separately.

## Completed measurements

The [artifact](../benchmarks/sparse-blocks-2026-09-10.json) contains nine successful processes at capacities 32, 128 and 512 with public seeds 1700–1702. It retains all observations, exact commands, source/build/upstream fingerprints and raw resource reports. There are 2,016 complete appends, 243 three-method prefix comparison rounds, 243 two-method point comparison rounds, 486 pairing-equation checks and 27 independent root checks. The middle repetition reverses capacity order; each query rotates method order. The capacity-16, seed-1699 pilot is excluded.

Measurements use the same Apple M4 Pro, 48 GiB RAM, macOS 26.6.2 and Rust 1.98.1 environment as the preceding screen, with parallel features and extra compiler flags disabled. Host load is uncontrolled; no confidence interval or service-latency claim is made. Setup material, validation data and reference computations contribute to the same process's memory measurements.

Append means below are medians of three process means. Setup figures are medians of three totals. Observed maxima are sample maxima, not theoretical worst-case bounds.

| Capacity | Original fixture setup, ms | Additional block setup, ms | Complete append, ms | Observed append maximum, ms | Historical coefficient encoding, bytes | All retained public group encodings, bytes | Whole-process peak RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 37.735 | 40.762 | 0.1010 | 0.1231 | 6,144 | 38,832 | 3.922–4.016 |
| 128 | 157.331 | 253.539 | 0.1009 | 0.2190 | 32,768 | 190,896 | 5.031–5.141 |
| 512 | 661.401 | 1,398.245 | 0.1004 | 0.1775 | 163,840 | 909,744 | 9.625–9.906 |

Root archives additionally occupy 1,584, 6,192 and 24,624 encoded bytes; inputs occupy 1,024, 4,096 and 16,384 bytes. The public column includes the original fixture, all complement/extent bases, and the additional G2 masks. It excludes scalar metadata, vector headers and actual curve-coordinate representations, which are reflected in whole-process RSS. A completed final carry writes exactly 2N-1 coefficients; the nearly flat small-capacity append means do not erase that worst-case field work.

Selected capacity-512 prefix queries follow. Figures are medians of three process medians; every compared result is the identical group element.

| Old / new endpoint | Block prover, ms | Requested quotient via coefficient FFT, ms | Complete FK rebuild and aggregation, ms | Prefix equation, ms |
| ---: | ---: | ---: | ---: | ---: |
| 42 / 128 | 3.277 | 7.647 | 686.141 | 0.974 |
| 127 / 128 | 4.326 | 7.814 | 685.215 | 0.977 |
| 85 / 256 | 5.740 | 7.620 | 708.265 | 0.974 |
| 255 / 256 | 7.505 | 7.746 | 722.696 | 0.969 |
| 170 / 512 | 9.307 | 7.745 | 806.464 | 0.979 |
| 511 / 512 | 12.845 | 7.823 | 804.758 | 0.982 |

Rebuilding every opening is an expensive way to answer one query here. The query-specific reference is therefore necessary: blocks beat it in 19 of the 27 summarized prefix cells, while losing the remaining eight. At larger old prefixes near capacity, the extra selected-extent MSM terms reverse the advantage. Beating the all-opening rebuild in every measured cell is not an end-to-end comparison with hSVC deployment or a hash log.

Point queries show the same capacity dependence. At endpoint 128 in capacity 512, the first/middle/last points take 2.725–2.761 ms with blocks versus 7.421–7.438 ms with direct division. At endpoint 512 they take 7.420–7.523 ms versus 7.418–7.459 ms. The middle and last full-endpoint cells favor the direct reference; small differences should not be generalized beyond these measurements. Point equations take about 0.89–0.92 ms in these cells. All 27 point cells, including unfavorable cases, remain in the artifact.

The release conformance test, Clippy with warnings denied, Rust 1.85 all-target checking and formatting pass. An initial compile identified a missing trait import; the import was fixed before testing or measurement. All reported runs use the final fingerprinted source. Independent checks also matched every raw report, payload formula, work counter, comparison order and summary cell.

The public tables and field archive remain superlinear, the arbitrary-query prover remains linear, and the cryptographic theorem remains conditional. A stronger reference is necessary before attributing old-endpoint improvements specifically to the block representation.

## Stronger control from the existing public update identity

The previous projector study already gives the off-diagonal identity

```text
K_ij = (c_j lambda_i-c_i lambda_j)/(h_i-h_j),
c_i = h_i/N,
K_ii = (lambda_i^2-lambda_i)/Z.
```

No block representation is needed to aggregate its coefficients. In this subsection index k means the natural exponent of omega, rather than chronological order. Permute the padded records and selected-prefix mask into natural domain order, giving arrays v and a. Define

```text
kappa_0 = 0,
kappa_d = omega^d / (N(1-omega^d))       for d!=0,
T(x)_k = sum_j x_j kappa_(j-k mod N).
```

The scalar ratio c_j/(h_k-h_j) is exactly kappa_(j-k). Expanding sum_i a_i sum_j v_j K_ij and collecting each Lagrange basis gives

```text
q = sum_k (a_k T(v)_k + v_k T(a)_k) lambda_k
    + sum_k a_k v_k K_kk.                         (2)
```

This is an exact polynomial identity obtained from the existing update formula. In a historical prefix, only the first n record positions can contribute to the first sum and only m positions to the diagonal sum. Thus (2) needs n+m MSM inputs, using the original Lagrange and diagonal G1 bases.

T is cyclic convolution with the reversed kappa vector. The [public Cauchy implementation](../benchmarks/projector-prefix/examples/support/public_cauchy.rs) derives kappa by batch inversion, precomputes the reversed vector's scalar FFT, and computes T(v) and T(a) with scalar FFTs. The two retained scalar tables occupy 2N field elements, or 64N encoded bytes. Per-prefix work is O(N log N) field arithmetic and an n+m-term MSM; proving reads no completed-block coefficients or block group bases. Records, roots, the original group key and verification masks remain linear in capacity.

For a point at i, T(a)_k is just the relevant kernel entry. Only T(v)_i is needed, obtainable by a direct n-term scalar sum. The point prover therefore uses O(n) field work and n+1 MSM inputs, again without a block archive. Its field work has the same order as the block point prover and a smaller retained representation. This removes any claim that the point improvement over a capacity-sized coefficient division requires the coset construction.

Equation (2) is a recombination of the already documented public update identity; no cryptographic novelty or stronger security assumption is claimed. Both methods output exactly the same certificate. The [separate comparison example](../benchmarks/projector-prefix/examples/public_cauchy.rs) keeps the first experiment's sources unchanged. Its conformance test checks 64 scalar convolution outputs, three nonzero kernel identities and all 400 historical point/prefix cases across the capacity-four binary vectors.

The [additional artifact](../benchmarks/public-cauchy-2026-09-10.json) records nine successful processes at the same capacities and seeds, with 486 alternating comparison rounds, 486 pairing checks and 27 root checks. All comparisons match. The independent capacity-16, seed-1699 pilot is excluded. The public scalar-table setup takes median 0.0187, 0.0395 and 0.1099 ms at capacities 32, 128 and 512, beyond the shared original fixture. It retains 2,048, 8,192 and 32,768 encoded table bytes. For comparison, the blocks' additional group bases plus historical field coefficients occupy 30,720, 167,936 and 851,968 encoded bytes; original parameters, masks, roots, inputs and metadata are additional for the relevant algorithms.

Selected paired capacity-512 observations follow, using medians of three process medians. These block timings come from this separate comparison, not from mixing samples across experiments.

| Query | Block prover, ms | Public Cauchy prover, ms |
| --- | ---: | ---: |
| Prefix 42 to 128 | 3.268 | 3.389 |
| Prefix 127 to 128 | 4.344 | 4.540 |
| Prefix 85 to 256 | 5.711 | 5.848 |
| Prefix 255 to 256 | 7.500 | 7.534 |
| Prefix 170 to 512 | 9.193 | 9.343 |
| Prefix 511 to 512 | 12.878 | 12.883 |
| Point 64 at 128 | 2.771 | 2.711 |
| Point 128 at 256 | 4.742 | 4.752 |
| Point 256 at 512 | 7.414 | 7.421 |

Across the 27 summarized prefix cells the block prover is faster in 24; across the 27 point cells it is faster in 16. Many point differences are tiny relative to the uncontrolled measurement conditions. This is not a claim of statistically established ranking. The relevant correction is the magnitude and cost of the comparison: at prefix 127 to 128, blocks improve 4.54 ms to 4.34 ms against the stronger reference, while carrying much more auxiliary state. The earlier 7.81-to-4.33 ms comparison against capacity-sized coefficient computation cannot establish that the block storage is necessary for most of that speedup.

Whole-process RSS for the additional experiment is 3.703–3.813, 4.656–4.750 and 7.891–8.094 MiB. Both block and Cauchy material coexist, so those observations do not measure the public Cauchy prover's isolated memory. Release conformance testing, Clippy with warnings denied, Rust 1.85 all-target checking and formatting pass. All raw reports, fingerprints, comparison orders, MSM input counts and summary cells were independently checked.

The two linear-key references also permit a simple future selection rule: use Cauchy coefficients when their n+m MSM inputs are fewer, and the ordinary quotient coefficients when N-1 are fewer. Both paths have been implemented separately; a combined dispatcher and its end-to-end benchmark have not been added. This inference needs no query-frequency assumption. It still has linear worst-case query work and inherits the same conditional cryptographic model.

The shared-block algebra is valid, but these controls substantially weaken its practical motivation. No measured result here establishes a general transparency-log improvement over the hash references. A sublinear arbitrary-history prover, efficient complete protocol and adequate security theorem remain unresolved.

The subsequent [composition study](HISTORICAL_COMPOSITION_RESEARCH.md) checks whether a few archived certificates can replace the linear work. It derives the exact masked-product relation and a restricted obstruction to record-independent scalar recombination, while reviewing the distinct interfaces offered by chainable and projective commitments. It does not rule out other history representations or proof primitives.
