# Coefficient prefix relation under an explicit algebraic model

Research date: 2026-09-09. The corrected local prefix relation admits the conditional reduction below, but the reduction restricts adversaries to the Algebraic Group Model (AGM). It therefore does not replace the current KZG security argument on the same terms. A [Rust arithmetic screen](../examples/support/coefficient.rs) implements the local equations and parameter checks; it is not a general log backend. No novelty, deployment-security, or SOTA claim follows.

This follows the [initial setup and prefix audit](COEFFICIENT_RESEARCH.md). The coefficient opening is a reindexing of the elementary punctured-power vector commitment described in [Pointproofs, Sections 1.3 and 4.1](https://eprint.iacr.org/2020/419.pdf). The monomial-divisibility prefix extension and the argument here are separate from that paper's aggregation protocol.

## Setup distribution and local statements

Let G1, G2, and GT have prime order p, with a nondegenerate pairing e. Source groups use additive notation. Choose tau uniformly from the nonzero field elements and fix a public global bound q, with 3q<p. Every local width B satisfies B<=q. Publish

```text
P_k = [tau^k]_1,  k in {0,...,2q} except q+1,
A_k = [tau^k]_2,  k in {0,...,q}.
```

Define T=e(P_1,A_q). The element H=[tau^(q+1)]_1 must remain unavailable. All widths use the **same** omitted exponent q+1. Publishing another same-secret parameter set that contains H invalidates this setup condition; deleting a local array entry does not repair such a disclosure.

Use the following explicit asymmetric missing-power assumption: given the groups, pairing, and arrays above for random tau, a probabilistic polynomial-time algorithm cannot compute H with non-negligible probability. This specifies both source-group inputs and the target, rather than silently importing a differently distributed q-type assumption. Its concrete security is not established by the experiment.

For t<=B scalar values v[0..t), write

```text
F_t(X) = sum_{j=0}^{t-1} v[j] X^(j+1),
C_t    = [F_t(tau)]_1.
```

An opening at i<t uses

```text
W_i = sum_{j != i} v[j] P_(q+1-i+j),
e(C_t,A_(q-i)) = e(W_i,A_0) T^v[i].
```

Every required G1 exponent avoids q+1. A nontrivial prefix statement at 0<m<t uses

```text
Q_(m,t) = sum_{j=m}^{t-1} v[j] P_(j-m),
e(C_t-C_m,A_0) = e(Q_(m,t),A_(m+1)).
```

The exponent m+1 is necessary because the first record multiplies X, not 1. It is available since m<t<=B<=q. Both proper proof types have one G1 element. Empty-prefix and equal-size proofs are canonical empty objects; equality requires the same commitment. The verifier checks endpoint bounds, subgroup membership, and the empty commitment. It pins the width and public powers through its local key; no network encoding or parameter-authentication protocol is supplied by this screen.

## Ordinary position binding needs no AGM restriction

Suppose two openings under the same commitment and position accept with v0!=v1. Their equations imply

```text
e(W0-W1,A_0) = T^(v1-v0).
```

Nondegeneracy gives H=(W0-W1)/(v1-v0). This directly contradicts the stated missing-power assumption. No polynomial extraction is needed for this particular game.

## Prefix disagreement: where AGM enters

The local disagreement game gives an adversary the public arrays and asks for sizes 0<m<t<=B, an index i<m, commitments C0,C1, two accepted openings (v0,W0),(v1,W1) with v0!=v1, and an accepted prefix quotient Q between C0 and C1. The commitments need not be honestly formed, and the adversary need not reveal either underlying vector.

The extra model restriction is precise: each adversarial G1 output comes with an efficiently recoverable linear representation in the supplied G1 inputs. Protocol-derived G1 inputs must themselves have known representations in the same arrays. Thus each output has a known formal polynomial of degree at most 2q whose coefficient at q+1 is zero. This model allows inspecting group encodings; it restricts how group outputs are represented. A Rust verifier cannot enforce that restriction on real adversaries.

Let c0(X), c1(X), w0(X), w1(X), and z(X) be these extracted representations. Set

```text
d(X) = c1(X)-c0(X),
w(X) = w1(X)-w0(X),
delta = v1-v0 != 0.
```

Acceptance gives two formal residual polynomials that vanish at tau:

```text
R_prefix(X) = d(X) - X^(m+1) z(X),
R_open(X)   = X^(q-i) d(X) - w(X) - delta X^(q+1).
```

Their degrees are at most 3q. They cannot both be the zero polynomial. If R_prefix is zero, every coefficient of d below degree m+1 is zero. Since i<m, the coefficient of X^(q+1) in R_open is

```text
d_(i+1) - w_(q+1) - delta = -delta != 0.
```

Otherwise R_prefix itself is nonzero. In either case, the reduction obtains a known, nonzero, degree-at-most-3q polynomial with tau as a root.

Its roots in the scalar field can be listed in expected polynomial time. For example, gcd(R,X^p-X) isolates the distinct field roots; modular exponentiation and randomized polynomial splitting recover its linear factors. There are at most 3q candidate roots. Comparing each candidate a against P_1=[a]_1 identifies tau, after which computing H is immediate. This contradicts the missing-power assumption for an algebraic adversary that wins the game.

This argument deliberately does **not** apply a degree/p probability bound to adaptively chosen representation coefficients. Such coefficients may depend on the supplied group encodings. Instead, the nonzero residual permits recovering the actual challenge secret. The reduction's polynomial-representation step is exactly the additional AGM requirement.

Consequently, the corrected relation has a conditional local prefix-disagreement argument in this model. It is neither a proof against unrestricted adversaries nor a machine-checked proof of the implementation. External hash-to-curve inputs, extra same-secret parameters, and a larger composed protocol require their own simulation analysis. No completed coefficient forest is asserted here.

## Checked punctured parameters

The screen's generator constructs only the punctured G1 array and the G2 array. Its public benchmark seed nevertheless discloses tau, so generated fixtures are outside the security claim.

The validator checks dimensions, the unique absent entry, canonical generators, nonzero subgroup points, and these relations:

```text
e(P_(k+1),A_0) = e(P_k,A_1)       for 0<=k<q,
e(P_0,A_(k+1)) = e(P_1,A_k)       for 1<=k<q,
e(P_(q+2),A_0) = e(P_q,A_2),
e(P_(k+1),A_0) = e(P_k,A_1)       for q+2<=k<2q.
```

The first chain and shared degree-one equation establish the low G1 powers. The second establishes G2 powers; the bridge crosses the omitted exponent without requiring its G1 point. The final chain establishes the high G1 powers. There are 3q-2 deterministic two-term pairing equations. These checks establish algebraic consistency, not random generation, secrecy, erasure, or absence of disclosures elsewhere.

## Costs and the integration decision

The shared arrays contain 2q G1 and q+1 G2 elements, or 192q+96 compressed bytes on BLS12-381. The direct verifier stores q+1 G2 elements and T; the screen's compressed representation totals 96(q+1)+576 bytes. These are payload counts, not allocator or RSS measurements. Supplying the G2 powers in every query instead would require authentication and change proof and verification costs.

Replacing the forest's local basis could reduce its prover parameter order from O(N^(2/3)) to O(N^(1/3)) under the summable schedule, assuming all levels share one global power array. However, the direct detached verifier's parameter order would increase from O(h) to O(N^(1/3)). Naively cloning the entire global table at each level would add another factor h; the local screen does not implement that composition. The same historical-row strategy still retains O(B^2) points for a full node and performs O(B) group work per inserted child; the basis change does not remove those terms. This is a resource tradeoff with an additional security-model restriction.

The [local cost screen](GENERAL_LOG_BENCHMARKS.md#coefficient-prefix-cost-screen) measures just the necessary commitment update, excluding record hashing, historical retention, and all witness-cache updates. It separately measures direct scalar openings and prefix quotients recomputed from provided vectors. This is an optimistic screen of the proposed substitution, not a matched end-to-end log comparison or a universal lower bound on coefficient constructions. The implementation remains in example support; the existing KZG backend is unchanged.

Four tests check the punctured power chains, the bridge, malformed setup/claims, all small histories under a shared q=8 with widths 2,4,8, zero/constant/random vectors, and independent field-polynomial evaluation. A detached verifier continues to work after the prover parameters are dropped. Symbolic tests cover every m and i at bounds 2 through 32, including arbitrary high representation terms. They test the key coefficient identity, not the existence of representations for unrestricted adversaries or the hardness assumption.

The later [PointProofs, Revisited author slides](https://iacr.org/submit/files/slides/2022/asiacrypt/asiacrypt2022/314/slides.pdf) describe removing AGM for the published aggregation protocol through a forking argument. That result does not prove this different prefix relation. Equifficient polynomial commitments are another relevant basis-conversion approach: the inspected version of [Garuda and Pari, Theorem 4.3](https://eprint.iacr.org/2024/1245.pdf) establishes its equifficient extractability in AGM. Merely substituting that primitive would not remove the model issue identified here; no EPC implementation or CT performance claim is made.

The subsequent [geometric prefix study](GEOMETRIC_PREFIX_RESEARCH.md) changes the prefix protocol rather than strengthening the theorem for this monomial equation. Its interactive responses interpolate directly to zero openings, giving a local disagreement reduction under the same punctured-power assumption and classical rewinding, without AGM. An X^2 commitment shift keeps its verifier within the existing G2 power distribution. Its linear-prefix prover cost, linear verifier table and missing detached/full-log composition prevent treating it as a SOTA replacement.

```sh
cargo test --locked --features algebraic --example coefficient_screening
cargo run --locked --release --features algebraic --example coefficient_screening
```
