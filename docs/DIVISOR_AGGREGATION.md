# Higher-degree divisors: what cached aggregation would cost

Research date: 2026-09-10. This companion to the [detached ordinary-opening study](DETACHED_OPENING_AGGREGATION.md) derives a possible aggregation equation for prescribed prefix divisors. It provides a conditional algebraic soundness argument and finite Rust checks, but no group benchmark, new prefix backend or SOTA claim.

## Generalized identity

Consider public monic nonconstant divisors Z_i of degree m_i and commitments `C_i=[f_i(tau)]_1`, with deg(f_i) <= M. The relation is `Z_i | f_i`. For a proper prefix in the existing ATS node, f_i is the difference between the new and old node polynomials, and `Z_i(X)=product_(j=0..m_i-1)(X-j)`. Empty and equal-prefix cases have their own canonical checks and need not enter this batch.

For an honest relation, write `q_i=f_i/Z_i` and suppose `Q_i=[q_i(tau)]_1` is cached. After fixing the full ordered statement, choose nonzero r, send `D=sum_i r^i Q_i`, and then choose t outside the roots of every Z_i. Set

```text
h_i,t(X) = (Z_i(X)-Z_i(t))/(X-t)
Pi = [sum_i r^i/Z_i(t) q_i(X) h_i,t(X)]_1
E  = sum_i r^i/Z_i(t) C_i - D.
```

Then

```text
sum_i r^i/Z_i(t) f_i(X) - sum_i r^i q_i(X)
  = (X-t) sum_i r^i/Z_i(t) q_i(X) h_i,t(X),
```

so the same final pairing equation `e(E,g2)=e(Pi,[tau-t]_2)` holds. The honest Pi polynomial has degree at most M-1; higher-degree G1 powers are not needed for this identity.

For an ordinary opening, Z_i=X-z_i and h_i,t=1. That special case explains why both ordinary messages can be computed from the original cached witnesses. For a degree-m_i prefix divisor, h_i,t has degree m_i-1 for every t. The quotient-witness point alone does not immediately provide its commitment product.

## A conditional soundness calculation

Retain the timely degree-M algebraic representations and power-SRS recovery premise of the ordinary-opening analysis. Define the genuine polynomial division, regardless of whether the claim is valid:

```text
f_i = q_i Z_i + a_i,       deg(a_i) < m_i.
A = monic lcm_i Z_i,       deg(A) = mu.
T_r(X) = sum_i r^i a_i(X) A(X)/Z_i(X).
```

Every summand has degree less than mu. If some claim is invalid, some a_i is nonzero. Viewing T_r as a polynomial in r with polynomial coefficients, its corresponding coefficient `a_i A/Z_i` is nonzero. Select any nonzero scalar coefficient in X: it is a nonzero polynomial in r of degree at most k-1. Thus uniform r in F_p* makes T_r identically zero with probability at most `(k-1)/(p-1)`.

Outside that event, let d represent D and set

```text
R(X) = A(X) (d(X)-sum_i r^i q_i(X)) - T_r(X).
```

R is nonzero because a nonzero polynomial of degree less than mu cannot equal a multiple of A. Its degree is at most M+mu. For uniform t outside the roots of A, the chance R(t)=0 is at most `(M+mu)/(p-rho)`, where rho is the number of distinct field roots of A. This bound need not be useful for large degrees relative to p; it is a root count, not a parameter recommendation.

For b representing the final Pi, define

```text
S(X) = sum_i r^i/Z_i(t) f_i(X) - d(X) - (X-t)b(X).
```

It has degree at most M+1. Outside the challenge events, `S(t)=-R(t)/A(t)` is nonzero, whereas acceptance implies S(tau)=0. Factoring S recovers tau exactly as in the ordinary-opening reduction. The interactive bound is consequently

```text
Adv_power-recovery(B) + (k-1)/(p-1) + (M+mu)/(p-rho).
```

For integer prefix divisors of lengths below p, they are nested and squarefree: mu=rho=max_i m_i. A prospective detached version would need to bind all prescribed divisors, or an injective specification of them, in every transcript. With the same query-algebraic raw-oracle argument its second-stage numerator would be M+mu. **The Rust detached ordinary-opening format does not implement that extension.** A verifier must compute or authenticate the actual Z_i(t); accepting prover-supplied scalars without an additional argument changes the relation.

Different prefix lengths do not eliminate the first challenge's cancellation term. For example, take Z_1=X, Z_2=X(X-1), Z_3=X(X-1)(X-2), and remainders `1, 0, -(X-1)(X-2)`. Their weighted rational remainder is `(1-r^2)/X`. This has two nonzero cancellation choices in a field of odd characteristic even though the three divisor polynomials differ. The distinct-point improvement for ordinary openings must not be transferred to this setting.

This remains a statement about registered polynomials. It does not prove byte-level prefix disagreement for the full ATS service, import the existing two-source SBDH theorem, or authenticate old-state padding and new-state extent automatically. Existing structural and boundary conditions remain part of that separate relation.

## Direct cache and query costs

A straightforward public implementation stores

```text
Q_i,j = [X^j q_i(X)]_1,       0 <= j < m_i.
```

It can construct Pi using the coefficients of h_i,t and one MSM over `sum_i m_i` cached points. D is an additional k-point MSM over the j=0 entries. The encoded shifted-witness payload is `48 sum_i m_i` bytes in BLS12-381. Neither scalar coefficients nor previously generated ordinary witnesses make this extra table free.

For nested integer prefix divisors, a direct scalar recurrence computes all needed Z_i(t) in O(max_i m_i+k) field operations. The verifier still accumulates k commitments and uses two pairing terms, but this direct divisor evaluation is additional work. More sophisticated factorial/product algorithms, authenticated evaluations or new commitments require their own cost and security analyses. No polylogarithmic divisor-evaluation algorithm is supplied here.

If a width-B node literally archives these shifted witnesses for every proper old length m and every later length t, the point count is

```text
sum_(m=1..B-1) m(B-m) = B(B-1)(B+1)/6.
```

This is cubic in B, compared with a quadratic count for one quotient point per history pair. Updating every shifted prefix entry at a node insertion likewise has quadratic worst-case group work in B. These are costs of the literal cache, not lower bounds on every possible representation: update sharing or a different schedule could trade among them. They cannot simply be omitted when proposing a compressed prefix proof.

The subsequent [Newton-cache study](NEWTON_PREFIX_AGGREGATION.md) removes this additional table for a coherent historical archive. Differences of already retained prefix witnesses supply a nested quotient basis for the same second message. Its Rust experiment retains the original quadratic triangle and no shifted-history points. Construction still reads a number of points proportional to the old prefix lengths, and the measured local totals favor the original separate witnesses.

## A limited span obstruction

There is a precise reason the ordinary two-sum shortcut fails in a restricted linear representation. For any monic degree-m Z, write

```text
h_t(X) = (Z(X)-Z(t))/(X-t).
```

The coefficient of X^(m-1-j) in h_t is a polynomial in t of degree j with leading coefficient one. Therefore the m coefficient functions, for j=0 through m-1, form a triangular change of basis from `1,t,...,t^(m-1)`. Evaluating at any m distinct t values gives a nonsingular Vandermonde matrix. The h_t span all polynomials of degree less than m.

Multiplication by a fixed nonzero q is injective in F_p[X], so the q h_t also span a space of dimension m. A representation consisting only of fixed polynomial multiples `q g_1,...,q g_s`, combined with public coefficients, needs at least m spanning directions to represent every q h_t as polynomial identities. The particular points q and qZ alone do not span that family for m>1. If t must avoid roots, there must be at least m allowed t values for this rank statement; p >= 2m is a sufficient condition.

This is a polynomial-span statement for that linear family, not a generic-group lower bound or a lower bound for all protocols. It says nothing by itself about algorithms with coefficient access, additional q-dependent encodings outside this family, nonlinear group constructions, proof recursion or changed assumptions. It does show why the single cached quotient cannot be substituted into the higher-degree formula by the same scalar weighting as an ordinary opening.

## Rust evidence and implication

The [finite-field Rust model](../benchmarks/recursive-compiler/examples/divisor_aggregation.rs) uses F_17. It tests integer prefixes, binomials and a third monic polynomial family at degrees 1, 2, 3, 5 and 8. Gaussian elimination confirms all 15 expected divided-difference span ranks. Across 64 nonzero quotient fixtures per divisor family, 14,016 honest quotient identities match independent division by X-t and the shifted-polynomial construction.

Four three-claim families then test repeated and nested divisors, nonzero remainders and valid relations. For each nonzero r they exhaust every degree-at-most-two d, a subset of the degree-five representation bound needed for those numerator polynomials. Across 314,432 residuals, all 4,402,048 direct rational/polynomial evaluations agree; nonzero residuals satisfy their actual degree root bound. The deliberately aligned invalid families each have two r cancellations, the other invalid family has none, and the valid family has all 16. The [joint evidence artifact](../benchmarks/detached-openings-2026-09-10.json) preserves the output.

These are finite arithmetic checks, not cryptographic security experiments or prefix performance measurements. The generalized identity offers constant group-proof payload only after paying for its prover information and verifier divisor work. The direct implementation does not improve the completed-child forest's arbitrary-history query bound and has not been added as a backend. The next construction would need to remove or justify these costs, as well as compose all log relations, before this route could satisfy the requested general SOTA result.
