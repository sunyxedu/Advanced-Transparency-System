# An exact prefix criterion for prime-power integer encodings

Research date: 2026-09-09. This independent algebraic derivation gives a direct prefix statement for canonical integer encodings, potentially avoiding the multi-query decomposition in [the field-functional approach](PREFIX_FUNCTIONALS.md). It is an exact number-theoretic lemma with Rust checks. **It is not yet a commitment protocol, a security reduction, or a SOTA construction.** Its cryptographic use requires the specific extraction and representation conditions below.

## The denominator identifies the first differing position

Let q be prime, K>=1, and alpha=q^K. Encode a finite sequence of canonical digits v_i in {0,...,q-1} as

```text
E(v) = sum_i v_i alpha^i.
```

The oldest position is the least significant digit. Pad two sequences a and b to a common capacity when comparing their encodings. For a preserved prefix of length m, consider the rational number

```text
Q_m = (E(b)-E(a)) / alpha^m.
```

Let den(Q_m) be its positive reduced denominator, with den(0)=1. If j is the first position at which the sequences differ, then

```text
den(Q_m) = alpha^max(0,m-j).
```

If the sequences are equal everywhere, the denominator is one. Consequently the following are equivalent:

1. a_i=b_i for every i<m.
2. Q_m is an integer.
3. Q_m has reduced denominator strictly less than alpha.

**Proof.** Write delta_i=b_i-a_i. At the first differing position j, the nonzero integer delta_j lies strictly between -q and q, so q does not divide it. Factoring the difference gives

```text
E(b)-E(a) = q^(Kj) [delta_j + q^K T]
```

for an integer T. The bracket is nonzero modulo q. Therefore the q-adic valuation of the difference is exactly Kj. The divisor alpha^m=q^(Km) has no prime factors except q. Reducing the quotient cancels precisely q^min(Kj,Km), leaving denominator q^max(0,K(m-j)), as claimed. Equality of the entire encodings is handled separately; the same argument also proves injectivity for unequal canonical digit vectors at a fixed capacity.

The strict denominator threshold is tight. A unit change at position m-1 gives quotient 1/alpha, whose denominator is alpha. Allowing that denominator would admit a change inside the preserved prefix. For m=0 the condition is always true, as required for an empty prefix.

The result also accommodates a witness written as an unreduced fraction u/v with 1<=v<alpha: its reduced denominator is at most v, so equality to Q_m still implies prefix agreement. No numerator bound is needed for the **algebraic implication**. A cryptographic extraction theorem may require numerator bounds and cannot omit them on that basis.

## Why the hypotheses cannot be dropped

An arbitrary encoding base larger than q does not support the same denominator threshold. With q=5, alpha=10, m=1, and a change from 0 to 2 in the first digit, the quotient is 2/10=1/5. Its denominator is below alpha although the prefix changed. Prime-power structure and the canonical digit range are part of the lemma.

Noncanonical coefficient representatives also change the problem. A multiple of alpha at one position can cancel a contribution at the next position in the integer encoding. Thus a proof about arbitrary bounded lifts must either establish their relation to the canonical encodings or prove a replacement lemma with its actual numerator/denominator and coefficient bounds. Ordinary equality modulo q is insufficient to import this particular argument.

The subsequent [bounded-rational replacement lemma](RATIONAL_PREFIX_RELATION.md) supplies one such implication. With coefficient magnitudes at most B, denominators at most D and coprime to q, and 2BD^2<alpha, the same strict quotient-denominator test forces prefix agreement modulo q. It is one-way for arbitrary lifts and does not supply compatible positional openings or a commitment reduction.

Authenticated old/new lengths, a shared encoding base, and a fixed interpretation of positions are required. Changing K changes every higher positional weight. The lemma does not prove that roots under different bases refer to a common history, nor does it authenticate record-to-digit encoding or a growing-capacity transition.

## What an integer commitment would need to prove

Suppose a commitment publishes C(v)=g^E(v) in a group of unknown order. Honest append can be expressed using B_n=g^(alpha^n):

```text
C_(n+1) = C_n B_n^(v_n),
B_(n+1) = B_n^alpha.
```

These are completeness equations only. They do not let a verifier infer an exact integer relation from an equality of group elements. Exponents in a finite group are interpreted modulo its order. A root-ratio equation therefore cannot replace the required commitment/extraction theorem.

A sufficient **ideal** prefix interface would authenticate fixed integer encodings E(a) and E(b), and prove the exact rational relation

```text
E(b)-E(a) = alpha^m Q,
den(Q) < alpha.
```

Under that interface, the lemma gives perfect correctness of the prefix implication. A real protocol must reduce a false accepted relation to a precisely stated assumption, with witnesses consistently tied to the same encodings across positional and historical queries. An extractor returning an unrelated rational representative of a group element does not automatically provide this interface. The soundness of range proofs, bounds on extracted rational denominators, adaptive endpoint selection, and the noninteractive transform all remain part of that reduction.

This distinction is why no verifier for the proposed relation is exposed in the Rust library. The exact arithmetic property is established; the required cryptographic realization is not.

## Relation to DewTwo and positional openings

The accessible indexed text of [DewTwo, Section 5.1](https://eprint.iacr.org/2025/129.pdf) describes canonical integer encodings of multilinear **coefficient** vectors and a prime-power base on the scale q^(7L). Its introduction discusses modular consistency and bounded-integer predicate arguments. Those features motivate investigating this lemma, but do not establish its protocol realization. The full paper and its extraction proofs have not been reviewed; no DewTwo implementation has been benchmarked here.

The coefficient representation is consequential. Encoding records directly as monomial coefficients makes integer-prefix divisibility meaningful, but an ordinary polynomial evaluation is then generally not a positional record opening. For example, with two variables,

```text
f(X,Y) = a_0 + a_1 X + a_2 Y + a_3 X Y,
f(1,1) = a_0+a_1+a_2+a_3,
```

so evaluation at (1,1) does not select a_3. A complete adaptation needs authenticated coefficient extraction, such as an appropriate integer-digit relation or stronger functional opening. Conversely, using the record vector as a multilinear **evaluation table** gives positional Boolean queries, but the integer encoding of its monomial coefficients no longer directly encodes record order. These two representations must not be conflated to claim both interfaces for free.

An honest integer digit relation can use E=L+v_i alpha^i+alpha^(i+1)U with integer 0<=L<alpha^i. Turning it into a succinct secure opening still requires a proof of the integer/range semantics and compatibility with the same committed E. The bounded-denominator prefix lemma alone does not supply that digit protocol.

The later [positional digit lemma](INTEGER_DIGIT_RELATION.md) sharpens this requirement: an exact relation, a rational low part in the same range, and den(U)<=floor(alpha/q) already force the correct digit and integer low part. The denominator threshold is sharp and differs from the prefix criterion. This is another exact implication; no compatible cryptographic extractor has yet been established.

## Full costs still matter

Maintaining B_(n+1) by ordinary binary exponentiation takes work proportional to log alpha in group operations; this cost is separate from raising B_n to the record digit. A precomputed table can move those powers outside the append interval, but its construction and storage must be charged. For a base parameter K proportional to log N, treating this refresh as an N-independent group operation would hide a growing exponent.

The canonical integer E(v) can have bit length Theta(n log alpha) in the worst case. A suffix quotient can likewise contain Theta((n-m) log alpha) bits. A short range/predicate proof does not imply that constructing its witnesses, processing those integers, or preserving all historical openings has constant cost. No timings for these steps are inferred from the lemma or from a published static proof-size bound.

The subsequent [direct arithmetic screen](INTEGER_COMMITMENT_SCREEN.md) measures both streamed basis generation and cached bases in Rust, with explicit preprocessing and payload counts. Its fixtures establish arithmetic consistency only. The separate [argument requirements](INTEGER_ARGUMENT_REQUIREMENTS.md) derive a random-prime checking bound and distinguish it from the exact extraction interface required here.

The candidate is worth further investigation because it expresses all-prefix agreement using one exact relation rather than a worst-case logarithmic list of ordinary field evaluations. Qualifying as the requested general transparency-log improvement still requires the cryptographic interface above, efficient positional openings, arbitrary historical service, complete parameter and archive accounting, and favorable measurements against the hash references.

## Rust checks

The fourth test in [prefix_functionals.rs](../tests/prefix_functionals.rs) exhausts every pair of canonical vectors for q=3 with four digits and q=5 with three digits, K in {1,2,3}, and every prefix. It independently reduces the quotient using a greatest common divisor and compares the result with the first-difference formula and the actual prefix equality. It also checks the tight threshold and the non-prime-power example. The finite arithmetic fits in u128 and uses no cryptographic group or big-integer backend.

Validation at the end of this study: all 54 ATS tests passed with all features, the four new tests passed on Rust 1.85, and formatting and Clippy checks passed. These results cover the implemented arithmetic and existing code, not an integer-commitment security reduction.

```sh
cargo test --locked --test prefix_functionals
```
