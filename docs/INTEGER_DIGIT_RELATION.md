# Exact positional digits from bounded rational tails

Research date: 2026-09-09. This independent algebraic derivation complements the [integer-prefix lemma](INTEGER_PREFIX_RELATION.md). It shows precisely when a rational tail and a low-remainder range are enough for a positional opening. **It is a mathematical lemma, not an implemented commitment proof, security reduction, or novelty claim.**

## A sharp denominator threshold

Let q>=2 and alpha>=q be integers. Encode a finite canonical vector with digits a_j in {0,...,q-1} as

```text
E = sum_j a_j alpha^j.
```

Fix a position i within the vector, padding with zeros if needed. A claimed digit c in {0,...,q-1} is correct if and only if there exist rational numbers L and U satisfying

```text
E = L + c alpha^i + alpha^(i+1) U exactly,
0 <= L < alpha^i,
den(U) <= floor(alpha/q).
```

Here den is the positive reduced denominator, including den(0)=1. No denominator bound or integrality assumption on L is needed. In fact, these conditions force both L and U to be the actual integer low part and tail. Unlike the prefix lemma, this result does not require q to be prime or alpha to be a prime power.

**Completeness.** Set L to the integer encoding below position i and U to the integer encoding above it. The low part lies in [0,alpha^i), and U has denominator one. Since alpha>=q, the allowed denominator bound is at least one.

**Soundness.** Write the true decomposition as

```text
E = L_0 + a_i alpha^i + alpha^(i+1) U_0,
0 <= L_0 < alpha^i,  U_0 an integer.
```

Subtracting the two exact expressions gives

```text
alpha^(i+1)(U-U_0) = L_0-L + (a_i-c) alpha^i.
```

The right side has absolute value strictly less than q alpha^i, since |L_0-L|<alpha^i and |a_i-c|<=q-1. If U differs from the integer U_0 and has reduced denominator d, then |U-U_0|>=1/d. But d<=floor(alpha/q) implies

```text
|alpha^(i+1)(U-U_0)| >= alpha^(i+1)/d >= q alpha^i,
```

a contradiction. Thus U=U_0. Now L-L_0=(a_i-c)alpha^i, while |L-L_0|<alpha^i. The only possible integer digit difference is zero, so c=a_i and L=L_0.

## Increasing the uniform bound by one is unsound

Put D=floor(alpha/q), d=D+1, and c=floor(alpha/d). Because d>alpha/q and d<=alpha, we have 1<=c<=q-1. For the zero encoding E=0 at any position i, choose

```text
L = alpha^i (alpha/d-c),
U = -1/d.
```

Then 0<=L<alpha^i and E=L+c alpha^i+alpha^(i+1)U exactly, yet c is a wrong nonzero digit. The reduced denominator of U is exactly D+1. Thus D is the largest uniform denominator threshold for this interface.

Requiring U to be nonnegative does not remove this boundary case. Use instead E=alpha^(i+1), whose digit at i is still zero, and U=1-1/d, with the same L and c. Now U is positive, its reduced denominator is still d, and the exact equation still holds. The encoding is canonical whenever the vector includes the next position.

For a concrete example, q=5 and alpha=25 give D=5. Allowing denominator six admits

```text
E=25, i=0, c=4, L=1/6, U=5/6,
25 = 1/6 + 4 + 25(5/6).
```

The real lowest digit is zero. Both range checks hold, and six is even below alpha. Consequently the prefix lemma's threshold den(Q)<alpha cannot simply be reused for a rational-tail digit opening. For alpha=q^K, the sufficient digit threshold is alpha/q=q^(K-1).

The low range's strict upper endpoint also matters. With the same q, alpha, E, and claimed digit, taking L=1 and U=4/5 satisfies the exact equation and the allowed denominator bound, but L is exactly alpha^i at i=0. A range check that mistakenly permits that endpoint would accept the wrong digit. The stated half-open range excludes it.

## Consequence for a cryptographic adaptation

A proof system that extracts appropriately bounded rational witnesses could potentially realize both interfaces: a prefix quotient with denominator below alpha and a positional tail with denominator at most floor(alpha/q). The digit statement also requires the exact low-remainder range and claimed canonical digit. The lemma removes one unnecessary requirement: L itself need not be proved integral if all the other stated conditions hold.

That observation does not establish that a particular integer argument supplies these witnesses. Both relations must be tied to the same fixed canonical encoding, authenticated length and base, and exact extracted equality. Relaxed range proofs may permit slack outside [0,alpha^i); their actual intervals would require a new bound. Congruences or group equations alone do not give the hypotheses. See [the extraction requirements](INTEGER_ARGUMENT_REQUIREMENTS.md).

The low-part witness can still contain Theta(i log alpha) bits and the tail Theta((n-i-1) log alpha) bits. A compact statement does not make witness generation, historical access, or proof production constant time. The [direct update screen](INTEGER_COMMITMENT_SCREEN.md) separately measures one commitment representation and does not implement this opening interface.

## Finite Rust checks

The fifth test in [prefix_functionals.rs](../tests/prefix_functionals.rs) exhausts all canonical three-digit vectors for q in {2,3,4,5}, using bases q, q^2, q^3, and 2q+1. It checks every position, candidate digit, and rational tail with denominator at most floor(alpha/q) in the interval that could satisfy the low-part range. Any accepted arithmetic relation must recover the correct digit, integer low part, and integer tail; each correct digit must admit a witness. It also checks the sharp boundary examples for zero and nonzero encodings.

These finite fixtures include a composite alphabet and bases that are not prime powers. They use signed exact integer arithmetic and no cryptographic backend. They support the implementation of the arithmetic checks; the general result is the proof above.

Validation at the end of this study: all 55 ATS tests pass with all features, all five field/ring/integer tests pass on Rust 1.85, and formatting and Clippy with warnings denied pass. These checks do not supply the missing cryptographic reduction.

```sh
cargo test --locked --test prefix_functionals
```
