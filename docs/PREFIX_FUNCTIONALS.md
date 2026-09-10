# Prefix agreement as an authenticated linear functional

Research date: 2026-09-09. This note specifies a possible prefix relation for the [incremental commitment work](ROKOKO_UPDATE_SCREEN.md). It derives its exact query decomposition and the conditions for a polynomial identity-test bound. [Rust tests](../tests/prefix_functionals.rs) check the identities over tiny fields and a product ring; a fourth test checks the [alternative integer criterion](INTEGER_PREFIX_RELATION.md). **No prefix proof backend or new SOTA result is implemented here.** The relations cover every prefix, with no assumption about query frequency or recency.

## The statement before choosing a commitment

Fix capacity N=2^L, an old length m, and a new length n with 0<=m<=n<=N. Let a and b be two fixed vectors over a field F, representing the records under two authenticated checkpoints. Indices use most-significant-bit-first binary strings of length L. Write

```text
delta_i = b_i - a_i,
E_i(r) = product_(j=0)^(L-1) [r_j if bit_j(i)=1, otherwise (1-r_j)],
P_m(r) = sum_(i<m) delta_i E_i(r).
```

The E_i form the Boolean Lagrange basis. At the Boolean point encoding i, P_m equals delta_i when i<m and zero otherwise. Hence P_m is the zero polynomial **if and only if** the two vectors agree at every preserved position. Its total degree is at most L. Empty prefixes give zero identically; full-capacity prefixes give the ordinary multilinear extension of the difference vector.

If a, b, and m are fixed before independent uniform r is sampled from F^L, a false prefix statement obeys

```text
Pr[P_m(r)=0] <= min(1, L/|F|).
```

This is the classical polynomial identity-test bound, not a novelty claim. One proof inducts on the number of variables: condition on the other coordinates, separate the event that the leading coefficient vanishes, and use the univariate root bound on the remaining nonzero polynomial. The resulting probabilities add to at most total-degree/|F|. A discrepancy at even one old position therefore remains covered; the bound does not become a sampling probability proportional to 1/m.

This statement assumes authenticated access to the fixed vectors' evaluations. A server simply announcing a zero P_m value proves nothing. Likewise, existence of some polynomial explaining a response after r is known does not justify treating that polynomial as fixed before r. The commitment proof must supply the appropriate simultaneous binding/extraction guarantee for the actual adaptive queries and exposed parameters.

In an ideal interface that fixes each checkpoint's vector before the challenge and authenticates all requested evaluations, the test has the bound above. If a concrete implementation simulates that interface except with probability epsilon_auth, the resulting bound is at most epsilon_auth+L/|F|. This is a conditional composition statement, **not** a reduction from RoKoko's, DewTwo's, or ordinary KZG's published definition. Establishing such an interface remains a separate obligation.

Length, capacity, record encoding, checkpoint identity, and parameter identity must also be authenticated. The equation concerns encoded field elements; preserving byte records requires a justified injective encoding or the additional collision-resistance assumption of the selected hash-to-field map. Capacity transitions and canonical padding, if required by the representation, are not proved by this equation.

## Exact reduction to ordinary evaluation queries

For 0<m<N, write m's bits as m_0,...,m_(L-1). Every index i<m has a unique first differing bit j, where m_j=1 and i_j=0. Earlier bits equal m and later bits are unrestricted. These disjoint Boolean subcubes partition the prefix.

For each j with m_j=1 define

```text
z^(j) = (m_0,...,m_(j-1), 0, r_(j+1),...,r_(L-1)),
c_j   = (product_(k<j) [r_k if m_k=1, otherwise (1-r_k)]) (1-r_j).
```

If f_a and f_b denote the ordinary multilinear extensions of the full vectors, then

```text
P_m(r) = sum_(j:m_j=1) c_j [f_b(z^(j)) - f_a(z^(j))].
```

To verify the identity, expand an evaluation at z^(j). Its Boolean coordinates select exactly that subcube; its remaining factors supply the suffix part of E_i(r). Multiplication by c_j supplies the fixed-prefix part. The disjoint partition accounts for every i<m once and no other index.

The formula uses exactly popcount(m) terms before dropping zero weights, at most L. The m=N case uses one unrestricted point r; m=0 uses none. A direct implementation with separate ordinary openings needs two authenticated evaluations per term, one per checkpoint. Batching might reduce proof overhead, but it must be proved for these queries; the identity alone does not grant a succinct aggregate functional opening.

Query weights and a compact plan can be generated in O(L) field operations and O(L) metadata by maintaining the prefix product. All query descriptions share r and m and add a cut position. Materializing every full L-coordinate query separately costs O(L popcount(m)) field slots. The Rust fixtures use the compact description and compare its coefficient at **every** Boolean basis vector, so the checked equality applies to every vector by linearity in the data.

This is a standard binary-prefix partition expressed algebraically, not a new cryptographic construction. It supplies an exact adapter specification and also exposes its costs. A worst-case prefix has L terms. The ordinary-query reduction does not give constant-size prefix proofs, constant-time verification, or a cheap historical opening generator.

## A small mask description is not a single PCS evaluation

The multilinear extension of the predicate i<m itself has a two-state arithmetic recurrence. Let e be the weight of branches equal to m so far, and l the weight of branches already less. Initialize (e,l)=(1,0). At coordinate x_j, update

```text
if m_j=0: (e,l) <- (e (1-x_j), l),
if m_j=1: (e,l) <- (e x_j, l + e (1-x_j)), using the old e.
```

The final l is the mask's multilinear extension. Branches already less contribute a factor (1-x_j)+x_j=1; branches already greater are dropped. This gives a width-two matrix-product representation, often called tensor-train rank at most two. It computes the public mask extension with O(L) work and constant working state.

That representation does not turn the masked functional into a single ordinary evaluation. For a concrete example over F_5, take N=4, m=3, and r=(2,2). Its weights, reshaped as a 2-by-2 matrix, are

```text
[[1,3],
 [3,0]].
```

The determinant is 1 in F_5, so its matrix rank is two. Every scalar multiple of a two-variable ordinary evaluation vector is an outer product and has matrix rank at most one. Thus no scaled single evaluation represents this masked query. The test also enumerates all scaled ordinary evaluation vectors over F_5 to check the conclusion directly. This excludes only that simple substitution, not a stronger functional commitment or a different aggregation protocol.

Nor may one multiply the two multilinear extensions at r. The extension of a pointwise Boolean product generally differs from the product of the extensions away from the Boolean cube. In the same example, let delta be nonzero only at index 3, outside the preserved prefix. P_3 is identically zero, but at (2,2) the difference extension is 4 and the mask extension is 2; their product is 3 in F_5. A verifier checking that product would reject a valid suffix-only change. A sumcheck-style treatment would need the correct Boolean-domain relation and its own authenticated final queries.

## Ring challenges require a separate denominator

The field bound cannot use the cardinality of an arbitrary ring in place of |F|. For R=F_5 x F_5, the nonzero degree-one polynomial

```text
P(X) = (1,0) X
```

vanishes at every input (0,u): five roots among 25 elements. Its zero probability is 1/5, exceeding degree/|R|=1/25. This elementary product-ring example is unrelated to any specific protocol's challenge mechanism. It prevents an unjustified transfer of the field proof to a ring-based implementation.

A useful sufficient replacement is a finite challenge set S in a commutative ring for which every difference of distinct members is a unit. A nonzero univariate polynomial of degree at most d then has at most d roots in S: otherwise evaluation at d+1 roots gives a Vandermonde linear system whose determinant is a product of units, so all coefficients must be zero. Induction gives the multivariate bound total-degree/|S| for independent samples from S. The denominator is the size of this **specified set**, not the ring's cardinality.

In F_q x F_q, the diagonal set {(u,u):u in F_q} has this property and size q. No such set can be larger, since each coordinate projection must be injective. The Rust test checks every nonzero degree-at-most-one polynomial over F_5 x F_5 on this diagonal set. Extension-field or ring challenge designs may provide other suitable domains, but their actual algebra and distributions must be inspected before assigning an error bound.

## Relation to the current candidate families

RoKoko's inspected [`open.rs`](https://github.com/lattice-arguments/rokoko/blob/58da08bdb4489d4ca57f00c90595c3d58484d052/src/protocol/open.rs) constructs tensor-product query rows and computes their inner products with the witness matrix. The mask's width-two recurrence is not that same rank-one query interface. Supporting it would require either the explicit multi-query reduction, a proved structured-relation extension, or another functional commitment. This note does not assume that a previous folding transcript or its norm analysis survives such a change.

[DewTwo, CRYPTO 2025](https://eprint.iacr.org/2025/129), is another relevant route. Its accessible introduction and [author slides](https://alireza-shirzad.github.io/assets/pdf/dewtwo.pdf) discuss integer encodings, range proofs, and modular consistency. The commitment and range-proof slides were inspected; the full paper was inaccessible, and no implementation was reproduced. The separate [integer-prefix analysis](INTEGER_PREFIX_RELATION.md) derives a direct bounded-denominator criterion and spells out why its cryptographic use still requires an extraction theorem and compatible positional openings.

The immediate construction question is therefore precise: can a commitment with cheap append/root maintenance authenticate this masked functional with better complete costs than the existing log references, while keeping the committed histories fixed and serving arbitrary endpoints? Neither a small mask circuit nor a fast incremental root resolves that question by itself.

A later [polynomial-projector study](PROJECTOR_PREFIX_RESEARCH.md) uses univariate interpolation and congruence modulo the full domain's vanishing polynomial. It specializes additive subvector proofs to prefix agreement and old padding. This is a different authenticated relation from simply multiplying multilinear evaluations at one challenge point. Its algebraic-model argument and measured dense historical cache leave full security and the required time/space improvement unresolved.

## Verification scope

The first three Rust checks exhaust every challenge, prefix, and basis coefficient through L=4 over F_5 for the query decomposition and mask recurrence. They also exhaust binary difference vectors through L=3 for the field zero-count bound, and check the single-query and product-ring examples above. The fourth checks the integer-prefix lemma described in the linked note. These finite checks supplement the stated algebraic proofs; they are not a PCS implementation, a proof of an external paper, or a concrete cryptographic security level.

```sh
cargo test --locked --test prefix_functionals
```
