# Polynomial-commitment laboratory

Implementation: [src/algebraic.rs](../src/algebraic.rs). Enable with `--features algebraic`. This measures a mathematical building block; **it is not a transparency-log backend**.

This document describes the standalone `Vector`. The separate `general_log` candidate composes additional prefix relations and historical proof caches; its analysis is in [GENERAL_LOG_RESEARCH.md](GENERAL_LOG_RESEARCH.md).

## Single evaluation openings

Use the BLS12-381 scalar field F, a capacity N=2^m, and an N-th root of unity ω. Encode vector element a_i as the polynomial's value at ω^i. With Lagrange basis polynomials L_i,

```text
f(X) = sum_i a_i L_i(X)
C    = [f(tau)]_1
B_i  = [L_i(tau)]_1
```

Changing a zero slot to a_i updates the commitment by `C <- C + a_i B_i`: one G1 scalar multiplication and addition after preprocessing, plus input hashing. This is a known linear-commitment property, not a new construction.

For z=ω^i and y=f(z), compute `q(X)=(f(X)-y)/(X-z)` and π=[q(τ)]₁. Check

```text
e(C - [y]_1, [1]_2) = e(pi, [tau]_2 - z[1]_2).
```

This is a standard [KZG evaluation opening](https://cacr.uwaterloo.ca/techreports/2010/cacr2010-10.pdf). The implementation uses one multi-pairing and validates that supplied G1 points are on the curve and in the correct subgroup.

Polynomial division proves completeness: `f(z)-y=0` makes the equation hold. If the same C and z have two accepted openings y≠y', their witnesses satisfy

```text
W = (pi - pi') / (y' - y) = [1/(tau-z)]_1.
```

This relates evaluation binding to the appropriate q-SDH-type problem. The algebra is not a formal security certification of this code or of a full transparency protocol. The actual asymmetric-pairing setup requires the corresponding assumption and parameter distribution.

## What the implementation costs

Values are mapped into F by domain-separated SHA-512 followed by modular reduction. This additionally requires **collision resistance of hash-to-field**, or suitable random-oracle modeling. SHA-512 collision resistance alone does not imply collision resistance after reduction. A roughly 255-bit scalar field gives roughly 127-bit generic birthday collision resistance, not 256-bit collision security.

The server stores N monomial SRS points, N Lagrange SRS points, and N scalars. The detached verifier has a constant number of group elements, ω, capacity, and a parameter identifier. Experimental setup locally samples τ and constructs the public bases; it provides neither MPC nor verifiable erasure.

`prove_value` performs an IFFT, synthetic division, and an MSM: **O(N log N) field work and an N-term MSM**. Verification has a constant number of pairing terms and group operations; computing ω^i additionally uses O(log N) field multiplications. The witness is 48 bytes, excluding values, commitments, parameters, and framing.

Capacity overflow returns an error; the code does not silently change domains or reinterpret previous commitments. Parameters retain no τ field. Public deterministic benchmark seeds nevertheless allow anyone to reconstruct the test trapdoor, so those parameters have no deployment security.

## Missing transparency semantics

An opening asserts only `f(omega^i)=hash_to_field(value)`. `Vector::append` is an honest construction algorithm, not a verified state transition. The verifier makes no assertion that other positions are empty or that a position was first assigned in a particular history.

A complete protocol would also need:

1. Preservation of every previously assigned position.
2. A unique, complete, stable mapping from arbitrary string keys to slots.
3. Latest-value or complete-history semantics tied to one authenticated timeline.
4. Setup validation, capacity expansion, witness maintenance, client state, and mechanisms to detect forks.

Logging a sequence of polynomial commitments with an ordinary Merkle log does not enforce these missing invariants. The module is deliberately not offered as an alternative `Dictionary` backend.

## An unresolved algebraic direction

Let I and I' encode an append-only index table of nonzero labels over a roots-of-unity domain D. Preserving occupied slots can be expressed as

```text
for x in D: I(x) * (I'(x) - I(x)) = 0.
```

Consequently, `I(X)(I'(X)-I(X))` must be divisible by `Z_D(X)=X^N-1`. This suggests a univariate quotient/random-point approach. The related multilinear invariant already appears in [IRONDICT](https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_hafezi.pdf); merely expressing it algebraically is not a new contribution.

The unresolved objective is reducing the **complete prover computation** from a capacity-wide scan to work sensitive to b changes, while preserving short proofs, small verifier state, index uniqueness, and cross-epoch security. Even when Δ=I'-I is sparse on D, random-point extensions and partially folded sumcheck evaluations may require dense work on the old polynomial. There is no justification for simply labeling the prover O(b log N).

This repository has no complete new protocol, security reduction, or SOTA result for that direction. It remains a research question rather than an enabled security backend.
