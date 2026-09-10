# What historical projector composition actually requires

Research date: 2026-09-10. The [public Cauchy control](SPARSE_BLOCK_PROJECTORS.md) removes unnecessary historical tables but retains linear proof-generation work. This study examines whether a few archived certificates can replace that work. It derives the exact composition equation and a narrowly scoped obstruction to recombining certificates with record-independent scalar weights. It does not prove a lower bound for all historical proving algorithms or establish a new SOTA log.

## Relevant primary construction and its interface

David Balbas's [2025 thesis](https://davidbalbas.github.io/files/PhDThesis.pdf) contains the chainable and projective functional-commitment constructions. Definition 4.8 supplies full input vectors to its prover. Definition 6.7 supplies a trapdoor to projection. These interfaces do not promise public recombination of existing certificates without their witnesses. Theorem 6.33 uses bilateral MDDH and KerDH assumptions, restricts its stated Boolean extraction interface, and bounds key size and proving time by O(lambda kappa^3 k^5 ell_C^5). Its concise proofs do not make that preprocessing disappear. Selected definitions, constructions and cost statements were read; PDF pages 138 and 154 were rendered. This is not a full security audit.

The basic projective commitment's matrix key in Section 6.7.1 alone contains, in each source group,

```text
2 kappa ell + 2 kappa^2 (1+ell^2)
```

elements. This count follows from the displayed T, basis and pair-indexed W matrices; it is not an optimized implementation or a lower bound. The full functional construction adds further material. These costs and interfaces prevent adopting the reviewed construction as a fast public history combiner.

Separately, the authors' [institutional description of holography accumulation](https://hpi.de/lehmann/news-3/four-accepted-papers-at-crypto-and-scn-2026.html) identifies stateless recursive proving and a polynomial-evaluation decider. Only that description was available in this review. It does not establish an implementation or arbitrary-history cost bound for ATS; the full construction would need to be inspected before applying it.

## Root-only projection has an information constraint

For this paragraph, fix an admissible setup and let the scalar field have size q. Write G_i=[lambda_i(tau)]_1. Every G_i is nonzero because tau lies outside the domain. The N prefix roots of a vector v are

```text
C_m = sum_(i<m) v_i G_i,             m=1,...,N.
```

The map from v to this tuple is injective: consecutive differences give v_i G_i, and multiplication by each nonzero G_i is a bijection from the scalar field to the prime-order group. This is a statement about information, not an efficient discrete-log algorithm.

Suppose an encoder retains only d group elements and a additional record-dependent bits, and a decoder tries to recover *all* these prefix roots from that representation. There are at most q^d 2^a representations but q^N equally likely input vectors. Even randomized encoding and decoding have average exact-recovery probability at most

```text
min(1, 2^a q^(d-N)).
```

To see this with randomization, sum the success probability over encoded states. For each state, the decoder's probabilities assigned to distinct target tuples sum to at most one, and each encoder probability is at most one. Public parameters or shared coins independent of the records can be fixed before applying the count.

Thus a single current root cannot by itself supply every earlier prefix root with general correctness, even if arbitrary computation is allowed. This bound permits a linear archive of roots or records and does not establish a lower bound on query time with such an archive. It also does not apply unchanged to a point-opening algorithm that receives the claimed record as additional input, or to the transcript-combination problem below, which already supplies multiple roots. The relevant state interface must be specified before importing a projection operation.

## Exact composition includes polynomial products

Use the existing fixed-capacity notation: Z vanishes on N distinct points, H_m is the prefix indicator polynomial, and f_n interpolates the first n records with zero padding. Let

```text
q_(a,b) = (f_b H_a-f_a)/Z,       a<=b.
```

For l<=m, H_l H_m and H_l agree throughout the domain, so

```text
D_(l,m) = (H_l H_m-H_l)/Z
```

is a polynomial. Direct substitution gives the composition identity

```text
q_(l,n) = H_l q_(m,n) + q_(l,m) - f_n D_(l,m).       (1)
```

To verify it, multiply the right side by Z, substitute both prefix equations and cancel f_m H_l and f_n H_l H_m. What remains is f_n H_l-f_l. Honest inputs have degree below N, and the result has degree at most N-2, even though the separate products on the right can have higher degree.

Equation (1) is useful if its polynomials are available. A G1 encoding of q_(m,n)(tau), however, does not supply an operation that multiplies it by H_l(tau) and returns another G1 element. Public encodings of a multiplier are different from a known field scalar. The same issue applies to f_n D_(l,m). The following argument makes one limited version of that distinction precise.

## No universal scalar-linear recombination in this interface

Fix 0<l<m<n<=N. Consider a proposed formula using the two adjacent certificates and three roots:

```text
q_(l,n) = alpha q_(l,m) + beta q_(m,n)
          + u f_l + v f_m + w f_n + T.               (2)
```

The coefficients and the data-independent polynomial T may depend on the public domain, endpoints and parameters. They must be the same for every record vector. This is a restriction on the proposed formula, not a claim that all useful algorithms have this form.

**Claim.** No such identity of polynomials holds for every record vector.

**Proof.** Compare two histories differing only at a position j with m<=j<n, by a nonzero value delta. The differences in f_l, f_m and q_(l,m) are zero. The other differences are

```text
Delta f_n      = delta lambda_j,
Delta q_(m,n)  = delta lambda_j H_m/Z,
Delta q_(l,n)  = delta lambda_j H_l/Z.
```

Subtracting the two instances of (2), multiplying by Z, and cancelling the nonzero polynomial delta lambda_j would force

```text
H_l = beta H_m + w Z.                               (3)
```

At a domain position before l, (3) forces beta=1. At a position from l through m-1 it forces beta=0. This is a contradiction. In coefficient-space terms, H_m and Z span a two-dimensional space, while adjoining H_l raises the rank to three.

The strict endpoint conditions matter. An empty preserved prefix has a zero certificate; equal endpoint segments can be copied or handled separately. The claim also does not cover weights that depend on record values, commitment/proof encodings, or data-dependent auxiliary state. The existing linear MSM provers use precisely such additional information.

## Conditional implication for encoded certificates

The preceding claim is an unconditional polynomial statement. Group encodings only give identities at tau, so a further argument is needed before transferring it to those encodings.

Assume the same valid prime-order group setup as the [projector study](PROJECTOR_PREFIX_RESEARCH.md#explicit-conditional-disagreement-reduction), with tau outside the domain and secret recovery hard from the actual exposed SRS. Consider an efficient combiner that explicitly forms a G1 scalar-linear combination of the five transcript elements in (2), plus a public data-independent group term. Its scalar weights are accessible to the reduction and depend only on public setup, endpoints and coins, not on the particular history.

Run it on two honest histories differing at j>=m, using the same setup and coins. If both outputs pass the prefix equation, nondegeneracy determines each certificate uniquely because Z(tau) is nonzero. Subtract the accepted equations. Since delta and lambda_j(tau) are also nonzero, they imply

```text
S(tau)=0,       S = H_l-beta H_m-w Z.
```

The polynomial claim proves S is nonzero, regardless of the weights. It has degree at most N and known coefficients. Factor it over the scalar field, list its field roots and identify tau by comparison with the public [tau]_1. This recovers the setup secret in expected polynomial time. If each honest-history call fails with probability at most epsilon, a union bound gives simultaneous success at least 1-2 epsilon under the coupled coins.

Consequently a combiner in this explicit restricted interface cannot be generally correct under the stated secret-recovery assumption. This is not ordinary discrete-log hardness with only two group inputs, a fresh Schwartz–Zippel bound, or an unconditional cryptographic impossibility. No secret-recovery code is implemented. General algorithms with record-dependent weights, additional authenticated data, a different primitive, or larger certificates remain outside the result.

## Rust conformance evidence

The [standalone Rust diagnostic](../benchmarks/projector-prefix/examples/projector_composition.rs) operates only on scalar polynomials. It independently checks the composition result against schoolbook multiplication and exact division, computes coefficient-matrix ranks by Gaussian elimination, and verifies the two distinguishing domain positions. It uses no group setup or evaluation secret.

Capacities 4 and 8 cover every binary vector. Capacities 16 and 32 use four reproducible full-field fixtures each. Every strict endpoint triple is covered, under both natural and bit-reversed domain orderings. The [retained artifact](../benchmarks/projector-composition-2026-09-10.json) records:

| Check | Count |
| --- | ---: |
| History/ordering fixtures | 560 |
| Direct prefix quotient checks | 29,232 |
| Composition identity checks | 72,960 |
| Strict mask rank checks | 1,188 |
| Independent domain-position checks | 1,188 |

Each rank check compares a rank-two matrix with its rank-three extension. The diagnostic's cubic-size quotient tables are small reference fixtures, not a proposed server archive. Its process time and resource report are retained for provenance, not presented as prover performance. Finite checks validate the identities on those fixtures; the arguments above establish their stated general scope.

The release test, complete diagnostic, Clippy with warnings denied, Rust 1.85 all-target checking and formatting pass. Initial Clippy findings concerned a bound's spelling and an index-only loop; both were corrected before the final build. The root ATS library and earlier prover sources are unchanged.

This result rules out one tempting shortcut and clarifies the interface to seek next. A proposed replacement must supply the missing operation or a different certificate representation, then charge its public parameters, retained history, per-append maintenance, arbitrary query work and final verification. Neither chainability terminology nor a short final proof establishes those costs by itself. The general-log SOTA objective remains open.

The [recursive-interval follow-up](RECURSIVE_HISTORY_RESEARCH.md) inspects the author's holography-accumulation slides and an accumulation compiler's conference overview. It gives an alternative interval relation with an explicit trace-extraction requirement and an executable Rust archive model. Its hypothetical PCD prover and succinct verifier remain unimplemented, so the model's successful checks are not a cryptographic performance result.
