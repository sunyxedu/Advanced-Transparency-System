# Partial fractions, prefix padding, and the Cauchy prover

Research date: 2026-09-10. Partial-fraction commitments provide another useful mathematical view of the prefix relation. The calculation below identifies an exact prefix-and-padding criterion and a public precomputation that removes one dense term. **It does not produce a faster general transparency log or establish the security of a new protocol.** After this precomputation, the historical prover still has the linear-size MSM already present in the [public Cauchy approach](SPARSE_BLOCK_PROJECTORS.md).

## Primary sources and scope

Jutla, Nema, and Roy's [EUROCRYPT 2026 paper](https://link.springer.com/chapter/10.1007/978-3-032-25330-9_15), *Partial Fraction Techniques for Cryptography*, presents key-value commitments and threshold encryption. The accessible publisher abstract states standard-model security under new q-type assumptions, with generic bilinear-group hardness evidence. Its notes distinguish zero values from absent keys. The full paper was not accessible in this review.

The author's [EUROCRYPT slides](https://ro.nema.page/talks/partial-fractions-eurocrypt-2026.pdf) and [Bay Area Crypto Day slides](https://ro.nema.page/talks/partial-fractions-bay-area-crypto.pdf) were available. The algebra, commitment and cost sections were read; selected equation pages were also rendered and inspected. Bay Area slides 13–16 explicitly show linear initial proof computation, a registrar knowing the setup secret, and the q-DistPole/q-SqPole assumptions. The registrar's work is part of that construction's cost. These slides do not establish an arbitrary-history log or its prefix reduction, and no upstream implementation was run.

The separate [polynomial-preprocessing review](CAUCHY_HISTORY_RESEARCH.md#mathematical-follow-up-polynomial-preprocessing) remains limited to the previously available indexed material. The full title is *On the Power of Polynomial Preprocessing: Proving Computations in Sublinear Time, and More*, by Campanelli, Carrillo, Cascudo, Fiore, Francati, and Gennaro; [Fiore's publication list](https://www.dariofiore.it/publications/) identifies it as SCN 2026. No complete reduction or dynamic-table implementation became available in this follow-up.

## An exact rational-function criterion

Fix N distinct public field elements h_0,...,h_(N-1), and work in the rational-function field F(X), before substituting a secret field element. Define

```text
K_i(X) = 1/(X-h_i),
F_v(X) = sum_i v_i K_i(X),
R_m(X) = sum_(i<m) K_i(X),
S = span_F {K_0,...,K_(N-1)}.
```

For i != j, partial fractions give

```text
K_i K_j = (K_i-K_j)/(h_i-h_j).
```

In contrast, K_i^2 has a double pole at h_i. Every member of S has at most a simple pole there. For vectors a and b of length N, consider

```text
W_(a,b,m) = F_b R_m - F_a R_N.
```

Its double-pole coefficient at h_i is b_i*1_(i<m)-a_i. Products at distinct poles contribute only simple poles, so

```text
W_(a,b,m) belongs to S
    iff a_i=b_i for i<m, and a_i=0 for i>=m.
```

This is an equivalence for all field values, including zero. Necessity follows by multiplying by (X-h_i)^2 and evaluating at h_i. For sufficiency, the diagonal terms vanish and the displayed partial-fraction identity decomposes all remaining products into S. No probability or computational assumption is used in this rational-function statement.

It has the same old-prefix semantics as the earlier projector relation: preserve the first m coordinates and certify the old vector's zero padding. It does not certify b_i=0 beyond a claimed new endpoint n. That is a separate extent obligation if the chosen log security definition requires it. Endpoint bounds and canonical empty/equal-size cases are also separate from this equation.

The tempting simpler expression (F_b-F_a)R_m belongs to S exactly when a_i=b_i for i<m. It places no condition on a_i for i>=m. This is sufficient for a relation that deliberately omits padding; it is insufficient when substituted for the stronger statement above. This observation concerns our proposed relation, not a defect claimed in the published scheme.

## The same vanishing condition in polynomial coordinates

Let

```text
Z(X) = product_i (X-h_i),
B_i(X) = Z(X)/(X-h_i),
d_i = Z'(h_i) != 0,
P_v = sum_i v_i B_i,
f_v = sum_i (v_i/d_i) B_i,
A_m = sum_(i<m) B_i,
H_m = sum_(i<m) B_i/d_i.
```

Here f_v(h_i)=v_i, while P_v(h_i)=d_i v_i. Also A_N=Z', because differentiating the product defining Z gives the sum of its N complementary products. Multiplication by Z converts F_v to P_v. Thus the corrected rational criterion is

```text
Z divides P_b A_m - P_a Z'.
```

In the quotient ring F[X]/(Z),

```text
P_v = Z' f_v,
A_m = Z' H_m,
P_b A_m - P_a Z' = (Z')^2 (f_b H_m - f_a).
```

These are congruences modulo Z, not unrestricted polynomial equalities. Since Z has distinct roots, gcd(Z,Z')=1, so Z' is a unit in this quotient ring. Consequently

```text
Z | (P_b A_m - P_a Z')
    iff Z | (f_b H_m - f_a).
```

The right side is exactly the old-prefix projector condition. This equivalence compares the algebraic statements. It does not identify their parameter distributions, transfer a security reduction, or supply a public conversion between group encodings under different setups.

## Removing a dense term with public products

Define the scalar Cauchy transform

```text
T(x)_i = sum_(j!=i) x_j/(h_i-h_j),
s_i = 1_(i<m).
```

Expanding the off-diagonal products gives

```text
w_i = b_i T(s)_i + s_i T(b)_i - a_i T(1)_i - T(a)_i,
W_(a,b,m) = sum_i w_i K_i + sum_i (b_i s_i-a_i) K_i^2.
```

The second sum vanishes precisely for the corrected prefix statement. These formulas follow by collecting the K_i coefficient from both ordered off-diagonal terms; omitting either orientation gives the wrong sign or coefficient.

The coefficients w can be dense even at an early endpoint. For example, a=e_0, b=e_0+e_1 and m=1 satisfy the criterion, but for every i>=2,

```text
w_i = -1/(h_i-h_0) != 0.
```

That fact does **not** force every prover to perform an N-point MSM. Precompute the public simple-pole products

```text
U_i = K_i (R_N-K_i).
```

For a valid prefix pair, the same witness is

```text
W_(a,b,m)
  = sum_i [b_i T(s)_i + s_i T(b)_i] K_i - sum_i a_i U_i.
```

To verify the identity, expand U_i. The omitted diagonal contribution from the first sum is sum_i b_i s_i K_i^2; subtracting F_a R_N leaves the opposite sum_i a_i K_i^2. Validity makes them equal. Equivalently, the numerator of U_i is the exact polynomial quotient B_i(Z'-B_i)/Z.

If a has support below m and b below n, the first sum needs at most n K_i bases and the second at most m U_i bases. Retaining the N U_i encodings therefore changes the direct group calculation to at most n+m MSM inputs. Its public parameter cost must be counted; these are not free per-record witnesses. The ordinary K_i bases alone can derive them using a group-valued Cauchy transform, so the identity does not authorize exposing the setup secret.

For a roots-of-unity domain h_i=omega^i, use the existing scalar convolution kernel

```text
kappa_0=0,
kappa_d=omega^d/[N(1-omega^d)] for d!=0,
C(x)_i=sum_j x_j kappa_(j-i mod N).
```

Direct substitution of 1/(1-y)=1+y/(1-y) yields

```text
T(x)_i = [sum_j x_j - x_i + N C(x)_i]/h_i.
```

Thus FFT convolution computes each T in O(N log N) scalar work. A permuted domain reorders the vectors before and after the transform. The reusable U_i group encodings can likewise be built by a group transform, with its setup work and memory charged. The Rust model below checks scalar identities; it does not implement that group setup.

This reproduces the existing pattern: linear group parameters and public correction bases, O(N log N) scalar query work, and O(n+m) group MSM inputs. It gives no sublinear bound for an arbitrary historical query. The dense example is a statement about coefficients in one basis, not a representation-independent lower bound. Public precomputation already provides a concrete reason not to overstate it.

## What a cryptographic extension still needs

After evaluating at a hidden tau, an honest rational witness suggests the pairing equation

```text
e(C_b, [R_m(tau)]_2)
  = e(C_a, [R_N(tau)]_2) e([W(tau)]_1, [1]_2).
```

A group element accepted by this equation does not automatically come with a known rational representation in S. The double-pole argument applies to those representations, whereas the verifier checks an equality at one hidden point. Proving that accepted conflicting certificates yield a solution to a stated hardness problem is the missing cryptographic step.

The published single-key binding claim under new pole assumptions must not be silently reused as this prefix-and-padding theorem. The exact assumption interface, group orientation, public auxiliary products, adaptive queries, and composition with point openings would all need to be covered. Alternatively, an algebraic extraction model would have to be explicit, with a reduction under the actual supplied parameters. None has been completed here. The model's passing checks provide neither unconditional security nor implementation assurance for an untrusted proof format.

## Reproducible Rust evidence

The [standalone example](../benchmarks/projector-prefix/examples/rational_prefix.rs) uses BLS12-381 scalar arithmetic and the existing locked dependencies. It generates no group setup or proof. Generic polynomial long division is independent of the rational-residue/Cauchy calculation.

It checks nine public domains: capacities 4, 8 and 16, each with natural roots of unity, bit-reversed roots, and nonuniform distinct points. All pairs of binary vectors are covered at capacity 4; larger fixtures include field-valued vectors and all historical prefix endpoints for four seeded histories. Across 6,768 cases, 2,796 satisfy the corrected relation and 3,972 do not. In 1,284 cases the simpler relation holds while padding does not. Every case checks the polynomial criterion, quotient-ring rescaling, full simple-plus-double-pole decomposition, public-product identity, and the simpler relation's exact semantics. The roots-of-unity FFT formula is additionally checked on all 28 standard basis vectors across the three capacities. The explicit future-density example checks 66 nonzero coefficients.

The [evidence artifact](../benchmarks/rational-prefix-model-2026-09-10.json) records the command, result, validation and source fingerprints. Formatting, Clippy with warnings denied, and Rust 1.85 checking passed. This is a finite conformance model, not a timing comparison or a complete cryptographic log. The calculation directs the next search toward a different historical witness representation or a stronger composable primitive; porting the same Cauchy MSM under rational notation would not close the SOTA objective.
