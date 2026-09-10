# What fixed group caches can cover

Research date: 2026-09-10. The [Newton prefix experiment](NEWTON_PREFIX_AGGREGATION.md) removed an unnecessary shifted-witness table but retained work proportional to prefix length. This follow-up gives a more precise restriction on an exact symbolic evaluator using fixed cached group inputs. **It neither proves a lower bound for all group algorithms nor supplies a faster transparency log.** The counting argument uses standard Vandermonde independence and cell sampling; no novelty is claimed for these techniques.

## The source-model distinction

The [earlier preprocessing review](CAUCHY_HISTORY_RESEARCH.md#mathematical-follow-up-polynomial-preprocessing) already considered Kedlaya–Umans scalar evaluation and the small-characteristic algebraic alternative. The former's modulus changes do not directly operate on a prime-order group module; the latter's fixed-characteristic asymptotics do not provide a uniform algorithm for the current cryptographic field. These observations alone do not prove an online lower bound.

The newer [Korten–Pitassi–Impagliazzo paper, revision 1](https://eccc.weizmann.ac.il/report/2025/030/revision/1/download), dated May 28, 2025, gives stronger static cell-probe bounds. Its introduction and Section 3.4.1 were inspected, and PDF page 26 was visually checked. Theorem 12 concerns a balanced Boolean projection of scalar polynomial evaluation over a characteristic-two field, with even probe count and a degree condition involving word length. The displayed bounds also depend on word length. This is not the BLS12-381 group-valued problem. No theorem from that paper is instantiated as an ATS lower bound, and no full-paper verification is claimed.

The [March 2026 MLE PCS catalog](https://alinush.github.io/mle-pcs) was also inspected for leads. Its author explicitly flags uncertain complexities and assumptions, and the page includes unfinished material. Its tables are not used as technical evidence here. A catalog entry cannot establish a new dynamic or historical-log interface.

## The exact symbolic model

Work over a field F. Fix a monic degree-m polynomial Z, a nonzero polynomial q, and a set T of K distinct field elements outside the roots of Z. For t in T the required polynomial is

```text
V_t(X) = q(X) (Z(X)-Z(t)) / ((X-t) Z(t)).                 (1)
```

For the Newton protocol, q=(f_n-f_m)/Z_m and Z=Z_m. The history, endpoints, q and cache are fixed before the fresh evaluation challenge t. The case q=0 has a zero answer and is excluded from this claim.

Allow an arbitrary cache of S polynomials A_1,...,A_S. They need not be monomial shifts, independent, linear in the record values, or inside the target span. A query may select its inputs as a function of t and the fixed history and do arbitrary scalar computation. It must express the answer as an **exact polynomial identity**

```text
V_t = sum_(j in J_t) alpha_j(t) A_j,       |J_t| <= s.   (2)
```

The coefficients are field scalars independent of the formal variable X. All group inputs that participate count, including setup generators, commitments and separately retained first messages. Intermediate group additions and scalar multiplications do not enlarge the span of their original inputs. A table made after t by combining old inputs is subject to the same accounting for those inputs.

This models an exact algebraic implementation of `[V_t(tau)]_1` from cached polynomial representations. It is deliberately stronger than correctness only at one sampled hidden tau. It does not cover recovering tau, arbitrary processing of point encodings, new challenge-dependent group oracles, or an auxiliary proof system. There is no claim here that every correct group algorithm has representation (2). There is also no deduction of cache bytes, field-operation time or CPU latency from s alone.

## Every small subset of target directions is independent

Write Z(X)=sum_(ell=0..m) z_ell X^ell, with z_m=1. Expanding the divided difference gives

```text
(Z(X)-Z(t))/(X-t) = sum_(j=0..m-1) t^j B_j(X),
B_j(X) = sum_(ell=j+1..m) z_ell X^(ell-1-j).
```

B_j has degree m-1-j and leading coefficient one. The B_j therefore form a basis of the polynomials of degree below m. For any r<=m distinct challenge values, the vectors `(1,t,...,t^(m-1))` have rank r by the Vandermonde determinant of their first r coordinates. An invertible change to the B_j basis preserves this rank. Multiplication by nonzero q is injective in F[X], and dividing each vector by its nonzero Z(t) preserves independence.

Consequently, **any r<=m distinct V_t are linearly independent**. Every subspace of dimension at most m-1 contains at most its dimension in target vectors. This remains true if the subspace contains polynomials outside the target span. Distinct roots of Z are unnecessary for this lemma; only Z(t)!=0 is needed for each requested value.

## Sampling gives a query-input bound

Assume S>=m-1 and 1<=s<m. Sample a uniformly random subset R of m-1 cache slots. Its span contains at most m-1 target vectors. If a query uses d<=s slots, its entire support is contained in R with probability

```text
binom(m-1,d) / binom(S,d)
  >= binom(m-1,s) / binom(S,s).
```

Whenever this containment holds, (2) puts the target inside the sampled span. Summing these probabilities over all K queries and comparing with the span's capacity proves the necessary condition

```text
K * binom(m-1,s) <= (m-1) * binom(S,s).                 (3)
```

If S<m and K>=m, the full cache cannot span all answers in the first place. If s>=m, argument (3) makes no assertion: m suitable basis inputs suffice to express the curve. The weaker union-of-supports bound `K<=s*binom(S,s)` misses the stronger constraint obtained by sampling m-1 slots when s is small.

The proof does not require a predetermined query schedule. If a query has several possible exact representations, choose any one support per challenge for the counting argument. Adaptively choosing which stored input to use cannot expand the set of target polynomials representable by at most s inputs. For a uniformly random t, the fraction of challenges admitting such a representation is at most

```text
min(1, (m-1) binom(S,s) / (K binom(m-1,s))).             (4)
```

Randomized input selection cannot raise success beyond the fraction that has any such representation. This is symbolic representability, not a cryptographic false-accept probability or a theorem about malicious prover behavior.

In a joint asymptotic regime with exponentially many challenges and polynomially many cache slots, (3) excludes a constant s whenever m grows past that constant: even the weaker upper bound `(m-1) S^s` is polynomial. It still permits input counts that grow with the security parameter and can be polylogarithmic in the log capacity. In particular, **it does not prove Omega(m) work for all m and S**, nor exclude a new sublinear evaluator.

## Why rank alone was insufficient

Store V_t separately for every allowed challenge. The target family can have rank m while a query reads exactly one of K cached points. This construction attains (3) for s=1 and S=K. Its storage can be enormous in a cryptographic field, but it is a valid counterexample to the unrestricted inference “rank m implies m reads.”

Changing the challenge distribution changes K and its soundness analysis. A short known challenge list cannot silently replace the original field challenge. Conversely, (3) imposes no restriction on the original separate prefix witness: that witness is q itself and has no random-evaluation parameter t. An efficient separate-witness lookup is fully consistent with the result.

## Rust validation and concrete bounds

The [standalone Rust example](../benchmarks/recursive-compiler/examples/linear_cache_coverage.rs) uses the compiler screen's existing locked dependencies. It checks the target's defining polynomial identity independently of its synthetic-division recurrence, then enumerates all eligible subsets for Vandermonde independence. Its finite field has characteristic seven. It includes every monic polynomial of degrees one through four, repeated-root polynomials, and both a constant and a nonconstant nonzero q.

A second screen uses Z=X^3-2, which has no roots in F_7. It tests all 57 projective directions in the three-dimensional target span, adds two directions outside that span, and enumerates every one- and two-input subspace. It also constructs the full seven-entry lookup table to demonstrate the rank-three/one-input distinction and checks the exact sampling count.

The concrete calculator uses the actual BLS12-381 scalar modulus and K=p-m, appropriate to m distinct integer roots. It evaluates (3) with exact multiword integers. Each row reports the smallest input count the inequality does not exclude, along with both sides of the last failing inequality and, when applicable, the first passing inequality. A passing necessary condition is **not an evaluator or an achievability claim**. The illustrative S=m, m^2 and m^3 budgets count all permitted source inputs; they are not measured ATS archive sizes.

Exact counts and calculator results are retained in the [evidence artifact](../benchmarks/linear-cache-coverage-2026-09-10.json). This is a deterministic algebraic diagnostic, with no pairing checks, new cryptographic parameters or performance comparison. The ATS library and prior experimental implementations are unchanged.

The exhaustive run checks 2,800 monic polynomials, 5,600 polynomial/quotient fixtures, 33,600 defining identities and 331,464 independent nonempty subsets. The subspace screen checks 59 single-input spans and 1,711 two-input spans. The full lookup control covers exactly two targets in each of 21 sampled pairs, for 42 incidences. These finite checks substantiate the implementation; the general lemma follows from the argument above.

| Degree m | Necessary inputs with S=m | With S=m^2 | With S=m^3 |
|---:|---:|---:|---:|
| 15 | 15 | 15 | 15 |
| 63 | 63 | 38 | 21 |
| 255 | 255 | 31 | 16 |
| 1,023 | 1,023 | 25 | 13 |

For example, m=63 and S=3,969 exclude every evaluator in this model using at most 37 source inputs on all challenges. They do not establish that 38 suffice. At larger m the bound is much smaller than m: the table makes its limited strength explicit. None of these entries is a measured latency or a cryptographic security level.

Both unit tests, formatting, Clippy with warnings denied and Rust 1.85 checking pass. An independent Python `math.comb` check recomputes all 12 bounds and every retained inequality side, making 1,524 exact comparisons. It also checks four count formulas, including `2*sum_(m=1..4) sum_(r=1..m) binom(7,r)*6^r*7^(m-r)` for the 331,464 subsets. Python is used only for this independent arithmetic cross-check; the diagnostic implementation is Rust. Unchanged core tests were not rerun.

## Consequence for the construction search

The Newton basis resolved redundant storage, and the present bound now makes a fixed few-input random evaluator with a modest fixed cache an explicit failed approach in this model. Faster scalar polynomial preprocessing, a different proof relation, and more general group algorithms remain separate possibilities. Any candidate must still account for setup, append maintenance, arbitrary historical queries, complete verification and its exact security assumptions. The general-log SOTA objective remains unresolved.
