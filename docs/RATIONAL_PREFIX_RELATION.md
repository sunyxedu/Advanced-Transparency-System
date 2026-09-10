# Prefix soundness for bounded rational coefficient lifts

Research date: 2026-09-09. The [canonical integer-prefix lemma](INTEGER_PREFIX_RELATION.md) does not directly describe a PCS whose extracted coefficients are rational lifts of field elements. This independent derivation supplies a sufficient bridge: the same strict quotient-denominator test still forces agreement of the field-valued prefixes when the coefficient heights are small enough. **The result is an exact algebraic implication, not a cryptographic extraction theorem or SOTA construction.**

## Statement and proof

Let q be prime, K>=1, and alpha=q^K. Let a and b be rational coefficient vectors padded to a common finite length. Every coefficient has absolute value at most B, reduced denominator at most D, and denominator coprime to q. Assume

```text
2 B D^2 < alpha.
```

Reduce each coefficient modulo q using the inverse of its denominator. For an authenticated prefix length m, define

```text
E(a) = sum_i a_i alpha^i,
Q_m = (E(b)-E(a)) / alpha^m.
```

Then

```text
den(Q_m) < alpha  ==>  a_i = b_i mod q for every i<m.
```

The implication is about field values. It does not require the extracted rational lifts themselves to agree at every preserved position.

**Coefficient difference bound.** Write two coefficients in reduced form as u/v and s/t. Their difference has numerator ut-sv before reduction, with

```text
|ut-sv| <= (|u/v|+|s/t|)vt <= 2 B D^2 < q^K.
```

Its denominator remains coprime to q after reduction. Consequently any nonzero coefficient difference delta has q-adic valuation r satisfying 0<=r<K. Here the q-adic valuation of a nonzero rational is the power of q in its numerator minus that in its denominator.

**First differing lift.** Suppose j is the first position where the rational lifts differ and put r=v_q(b_j-a_j). Every later weighted difference has valuation at least K(j+1), whereas the first has valuation Kj+r<K(j+1). A sum with a unique term of minimum q-adic valuation has that same valuation: after factoring out its power of q, the first term is a unit modulo q and all later terms vanish modulo q. Therefore

```text
v_q(E(b)-E(a)) = Kj+r,  0<=r<K.
```

This also proves that different bounded rational vectors cannot have the same exact encoded rational number under these hypotheses. It does not prove binding of a finite-group commitment to that number.

**Prefix consequence.** If j<m, the reduced denominator of Q_m contains the q-power

```text
q^(K(m-j)-r).
```

For j<=m-2, that power is at least q^(K+1), which exceeds alpha. Such a j is impossible if den(Q_m)<alpha. The only remaining possible first difference inside the prefix is j=m-1. In that case r=0 would put alpha in the denominator and is also impossible; thus r>=1, so a_j=b_j modulo q. All earlier lifts agree exactly. If j>=m, or no coefficient differs, the prefix conclusion is immediate. The m=0 case is vacuous.

Other primes in the quotient's denominator can only increase its size; ignoring them in this argument is conservative.

## Completeness and representation boundaries

This is a one-way statement for general rational lifts. With q=3, alpha=27, a=(-1,0), b=(2,0), and m=2, the field prefixes agree, but Q_m=3/27^2 has denominator 243. The test rejects that pair of lifts. A protocol whose honest commitment algorithm uses canonical integer digits retains the original lemma's completeness: genuinely preserved canonical prefixes give an integer suffix quotient. This does not imply completeness for arbitrary alternative lifts of the same field vector.

The coefficient-size condition cannot simply be omitted. For q=5 and alpha=25, the coefficient vector (25/2,-1/2) encodes exactly zero, yet its second field coefficient is nonzero. Both denominators are coprime to q. The large first coefficient permits a base carry that cancels the second coefficient. The sufficient bound fails for this example. No optimality claim is made for the factor 2BD^2.

The new implication also does not make the earlier [integer digit-opening lemma](INTEGER_DIGIT_RELATION.md) a compatible coefficient-opening protocol. Even inside the sufficient bound, (1/2,1/2) in base 25 encodes the integer 13. Its field coefficients modulo 5 are (3,3), while ordinary integer division gives radix digits (13,0). In particular, the second radix digit is not the second field coefficient. A combined protocol must authenticate one consistent interpretation across inclusion and prefix proofs. These are small arithmetic examples, not claims about accepted proofs in a published implementation.

The subsequent [coefficient-window lemma](COEFFICIENT_WINDOWS.md) provides a compatible algebraic route: a window identifies an auxiliary encoding's selected coefficient and zero suffix, and this prefix theorem transfers its field value to the target. It uses the same sufficient base condition and avoids radix-digit interpretation. Cryptographic linkage and proof-generation costs remain separate requirements.

## A parameter calculation for the published coefficient scale

The accessible [DewTwo extraction excerpt, PDF page 53](https://eprint.iacr.org/2025/129.pdf), describes bounded rational coefficient lifts. Consider the scale

```text
N = 2^L,
B = N q^(2L+1) + 1,
D = N^(8L) (2L)^lambda,
alpha = q^(7L).
```

The added one in B is conservative. Suppose lambda is an integer at least 64, 4<=L<=lambda/4, and q>2^lambda. Then this scale satisfies 2BD^2<alpha. This is a calculation about the displayed bounds; it neither transfers an extractor to a new protocol nor asserts a concrete security level.

To verify the inequality, use B<=2Nq^(2L+1), so it suffices to show

```text
q^(5L-1) > 4 N D^2.
```

Set t=ceil(log2(2L)). The right side is at most 2^T, where

```text
T = 2 + L + 16L^2 + 2 lambda t.
```

It is enough to prove (5L-1)lambda>T. For L>=12, we have 2t<=L-2: check L=12 and 13, then increase L by two; the corresponding upper bound on 2L doubles while 2L itself increases by four. It follows that

```text
(5L-1)lambda-T
  >= 4L(lambda-4L) + lambda-L-2
  > 0.
```

For the remaining integers 4<=L<=11, the direct bound 2t<=L+3 gives

```text
(5L-1)lambda-T
  >= (4L-4)lambda - 16L^2 - L - 2
  >= -16L^2 + 255L - 258
  > 0.
```

The last quadratic is concave; its values at the endpoints are 506 and 611. Thus it is positive throughout the interval. This establishes the sufficient coefficient condition without enlarging the displayed alpha.

The denominator must still be invertible modulo q for a coefficient to have the intended field interpretation. That condition, exact equality of extracted encodings, and compatibility across statements require inspection of the actual proof definitions. A magnitude calculation alone cannot supply them.

## Costs and remaining protocol work

The [integer append measurements](INTEGER_COMMITMENT_SCREEN.md) already charge the cost of the displayed large base. This lemma avoids introducing an additional base-size requirement for the bounded-rational prefix implication; it does not reduce the measured update cost.

For a vector of n coefficients, an arbitrary rational encoding has a denominator dividing the product of its coefficient denominators, with an O(n log D) bit-length bound. Its numerator has an O(n(log alpha+log D)+log B) bit-length bound. Honest canonical encodings have smaller denominators, but extraction arguments must use their actual witness bounds. Succinct proof size is not a bound on these representations or their processing cost.

The remaining cryptographic task is to prove that the same roots and query statements yield fixed compatible bounded-rational encodings and an exact quotient with the required denominator. Efficient coefficient openings, authenticated lengths, adaptive historical queries, and all archive costs remain necessary. The [argument requirements](INTEGER_ARGUMENT_REQUIREMENTS.md) record the distinction between this relation and a random-prime or group-equation check.

## Rust validation

[rational_prefix.rs](../tests/rational_prefix.rs) uses exact signed rational arithmetic. It enumerates all pairs of small bounded-rational vectors, every prefix, and several prime-power bases satisfying the coefficient bound. It checks the first-difference valuation formula and the accepted-prefix field implication, including negative and fractional lifts. Separate cases cover non-equivalence, an out-of-bound carry, and the mismatch between field coefficients and ordinary radix digits.

A second test checks the conservative integer exponent inequality for every lambda from 64 through 512 and every allowed L, and records a smaller boundary where that estimate fails. The finite checks are implementation evidence; the general statements are proved above. Neither test implements a PCS or extractor.

Validation at the end of this study: all 57 ATS tests pass with all features, both new tests pass on Rust 1.85, and formatting and Clippy with warnings denied pass. These results do not establish the missing protocol reduction or a SOTA performance result.

```sh
cargo test --locked --test rational_prefix
```
