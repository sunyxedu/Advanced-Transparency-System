# Coefficient windows for a consistent log interpretation

Research date: 2026-09-09. This independent algebraic derivation gives positional and extent statements for the same bounded-rational representation used by the [prefix theorem](RATIONAL_PREFIX_RELATION.md). It avoids interpreting rational field coefficients as ordinary integer radix digits. **The results are exact implications and equivalences for rational numbers. No cryptographic proof backend or SOTA log is implemented by this study.**

## A window characterizes a coefficient and its zero suffix

Let B and D be positive integers, and let alpha be an integer such that

```text
alpha - 1 >= 2 B D^2.
```

Every coefficient a_j has absolute value at most B and positive reduced denominator at most D. Let c be another rational number satisfying those same bounds. Define

```text
E(a) = sum_j a_j alpha^j,
G_i = sum_(0<=j<i) alpha^j = (alpha^i-1)/(alpha-1),
G_0 = 0.
```

For any position i in the padded coefficient vector, the following statements are equivalent:

```text
|E(a) - c alpha^i| <= B G_i;

a_i = c, and a_j = 0 for every j>i.
```

The window is symmetric and includes both endpoints. It permits all lower coefficients within their existing magnitude bounds. Neither alpha being a prime power nor coefficient denominators being invertible modulo a prime is needed for this window lemma alone.

**Excluding a higher coefficient.** Suppose j>=i+1 is the highest nonzero position. A nonzero coefficient with denominator at most D has absolute value at least 1/D. Thus

```text
|E(a)| >= alpha^j/D - B G_j > B G_j >= B G_(i+1).
```

The strict inequality follows from alpha-1>=2BD: alpha^j/D>=2B alpha^j/(alpha-1), whereas 2B G_j=2B(alpha^j-1)/(alpha-1). But the window implies

```text
|E(a)| <= |c| alpha^i + B G_i <= B G_(i+1),
```

a contradiction. Hence all positions above i are zero.

**Identifying the coefficient.** With no higher coefficients, subtracting c alpha^i and bounding the lower terms gives

```text
|a_i-c| alpha^i <= 2 B G_i < alpha^i/D^2.
```

The final strict inequality follows from alpha-1>=2BD^2 and alpha^i-1<alpha^i. If a_i differs from c, their difference has reduced denominator at most D^2 and therefore absolute value at least 1/D^2. This contradicts the displayed bound. Thus a_i=c exactly. This proof also covers i=0, when the window has radius zero.

**Reverse implication.** If a_i=c and every higher coefficient vanishes, the difference E(a)-c alpha^i consists only of the lower terms. Their absolute values sum to at most B G_i, as required.

## An extent certificate

The same leading-term argument gives another equivalence:

```text
|E(a)| <= B G_m
  iff
a_j = 0 for every j>=m.
```

The forward direction excludes a highest nonzero position j>=m using |E(a)|>B G_j>=B G_m. The reverse direction is the triangle inequality. For m=0, this says that only the all-zero vector can encode zero within these bounds.

This is an extent statement for the flattened positional encoding. It is not automatically a degree-bound proof for an existing multivariate PCS API. Its cryptographic use requires authenticating the bound on the same extracted encoding as the other statements.

## Combining the window with prefix soundness

Now also let q be prime, alpha=q^K, B>=q-1, and require every coefficient denominator to be coprime to q. Use the [prefix theorem's bound](RATIONAL_PREFIX_RELATION.md), 2BD^2<alpha. Since all parameters are integers, it implies alpha-1>=2BD^2, so no extra base-size condition is introduced.

For a target encoding E(b), a position i, and a canonical claimed digit c in {0,...,q-1}, provide an auxiliary bounded-rational encoding E(a). The two exact conditions

```text
|E(a) - c alpha^i| <= B G_i,
den((E(b)-E(a))/alpha^(i+1)) < alpha
```

force b_i=c modulo q. The window first establishes a_i=c and a zero suffix. The quotient condition then makes the first i+1 field coefficients of a and b agree. Both arguments refer to the same coefficient interpretation; no integer-radix decoding is used.

**Honest completeness.** For a log with canonical integer digits, choose a to be its prefix ending at i, padded with zeros. Its lower terms lie in the window, and the difference quotient is the integer encoding of the remaining suffix. The auxiliary commitment can refer to the actual historical prefix checkpoint. This establishes availability of the arithmetic witnesses for every position and historical endpoint of an honest log, independent of query frequency.

As in the preceding prefix study, this is not completeness for every alternative rational lift of a field vector. That stronger property is not inferred from canonical completeness.

## The resulting conditional log interface

These lemmas give a common algebraic meaning to the following statements:

| Statement | Exact relation to authenticate | Algebraic consequence |
|---|---|---|
| Checkpoint extent n | A bounded-rational encoding E_n with abs(E_n)<=B G_n | Coefficients outside the claimed length are zero |
| Consistency from m to n | m<=n and den((E_n-E_m)/alpha^m)<alpha, for certified endpoints | All m old field values are preserved |
| Inclusion at i<n | An auxiliary encoding satisfying the coefficient window and the prefix relation of length i+1 | The target field value equals the claimed canonical digit |

A real checkpoint must authenticate its length, root, and parameter identity. Records must be bound to the claimed field digits by the selected record encoding. Arbitrary historical queries require retention or reconstruction of the relevant records, roots, and proof witnesses.

A sufficient proof backend must provide **simultaneously consistent extracted encodings** for all roots in a verification transcript, enforce the coefficient bounds and denominator conditions, and authenticate the exact equations, windows, and extents for those same values. Separate accepted statements about unrelated representations are insufficient. Outside failures of these cryptographic properties and record encoding, the lemmas leave no additional probabilistic algebraic error. No error bound or adaptive composition theorem for an actual backend is asserted here.

An integer-quotient argument is a sufficient stronger implementation of each quotient condition, since an integer has denominator one. Honest canonical logs admit those integer quotients. Choosing that stronger relation does not itself solve the linkage between a proof's integer witnesses and the committed endpoints.

## One useful same-root binding calculation

Consider the explicitly specified rational opening relation

```text
C^v = g^u,  E=u/v,  v>0.
```

If the same C has two such openings, (u,v) and (s,t), then

```text
g^(ut-sv) = 1.
```

If their exact rational values differ, ut-sv is nonzero. Therefore producing both openings yields a nonzero multiple of the order of g. Under an assumption that finding such a multiple is computationally infeasible for the chosen group setup, this relation is binding to its exact rational value. Combined with the bounded-rational encoding's injectivity, it also binds the coefficient vector. The argument requires efficient extraction of the actual openings and includes the bit lengths of the cross products.

That order-multiple assumption follows from the following explicit strong-root game for the same distribution of g: it is infeasible to output X and an integer e>1 with X^e=g. Indeed, a nonzero order multiple k immediately gives X=g and e=abs(k)+1. This reduction requires polynomial-size extracted integers and an exponent format permitting that e. It makes no security claim for the append benchmark's deterministic modulus/base fixture.

This is a conditional binding reduction for the displayed relation. It does not establish that a particular PCS, integer argument, group encoding, or noninteractive transform supplies these openings jointly. The ATS arithmetic tests implement none of those components, and a finite group cannot provide unconditional binding to arbitrary rational or integer exponents.

## Public arithmetic and costs

The public geometric sum can be evaluated without division. For pairs (P_k,G_k), where P_k=alpha^k, concatenation obeys

```text
(P_m,G_m) * (P_n,G_n) = (P_m P_n, G_m + P_m G_n).
```

Binary exponentiation of this pair computes P_i and G_i in O(log i) ring operations for i>=1, with the i=0 case explicit. This works modulo a challenge prime even when alpha-1 is not invertible. For example, alpha=25 modulo 3 gives G_i=i modulo 3; dividing by alpha-1 modulo 3 would be invalid. The Rust check implements the division-free arithmetic, not a modular proof verifier.

An arithmetic-circuit argument might use this compact public computation. It still has to establish exact integer or rational relations. O(log i) modular arithmetic at verification is not a bound on the prover's large-integer work. Materializing alpha^i, the encoded prefix, or a comparable range witness takes O(i log alpha) bits in the canonical case.

The accessible [DewTwo introduction, PDF page 5](https://eprint.iacr.org/2025/129.pdf), explicitly distinguishes short four-square range witnesses from the cost of constructing them. It replaces the earlier decomposition approach with more squares and quasilinear arithmetic work. This is a warning against inferring fast proof generation from a short range statement; it is not a lower bound ruling out every faster decomposition algorithm. Only the indexed discussion was reviewed here.

The earlier [append screen](INTEGER_COMMITMENT_SCREEN.md) remains the available measurement for this direct commitment representation. The new window lemma changes neither its exponentiation work nor its measured latency. A full candidate must still account for the root certificates, auxiliary roots, range and quotient proofs, all historical witness work, setup, and retained storage. No end-to-end benchmark is inferred from this algebraic composition.

The subsequent [range-witness study](RANGE_WITNESS_RESEARCH.md) tightens the greedy decomposition's precision accounting and measures a known recursive square-root algorithm in Rust. It improves large witness construction in that backend, while leaving the cryptographic and general-log requirements above open.

## Rust checks

The third test in [rational_prefix.rs](../tests/rational_prefix.rs) exhausts bounded-rational vectors, all selected positions, and every bounded candidate coefficient in its fixtures. It checks both directions of the coefficient-window and extent equivalences, including negative and fractional coefficients. It then combines every applicable auxiliary window with target encodings and verifies that an accepted quotient condition forces the claimed field value. Canonical logs are checked separately for completeness.

The fourth test compares binary pair evaluation with direct geometric summation for prime and composite moduli, including cases where alpha-1 is noninvertible. These tests use only small exact integer arithmetic. They do not implement a commitment, extractor, range argument, or cryptographic verifier.

```sh
cargo test --locked --test rational_prefix
```

Validation on 2026-09-09: all 59 tests in the root package's all-feature suite passed. The four rational-prefix/window tests also passed with Rust 1.85, and all-target/all-feature Clippy passed with warnings denied. These are finite implementation checks of the stated arithmetic scope.
