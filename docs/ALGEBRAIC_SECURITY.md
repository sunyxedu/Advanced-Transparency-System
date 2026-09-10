# Algebraic Log: Explicit Binding Games and Reduction

This document specializes the security argument to the implemented integer-domain prefix relation and the hierarchical log. It is a conditional mathematical argument for an abstract protocol. It is not a proof that a hardness assumption is true, a machine-checked proof, or verification of the Rust implementation.

**The theorem does not apply to the public-seed benchmark parameters.** Those seeds reveal the setup secrets. The implementation now validates public powers and derives the node tables without trapdoors. Authentication of ceremony output, an MPC/erasure argument, and independent review remain missing.

## Group model and exact assumption

Let G1, G2, and GT have prime order p, with generators g1 and g2 and a nondegenerate bilinear pairing e:G1×G2→GT. Source groups use additive notation and GT uses multiplicative notation. Every externally supplied point must belong to the intended subgroup. Write `[f(a)]_j=f(a) g_j`.

For clarity, assume the following two-source q-SBDH variant explicitly: given

```text
([a^k]_1, [a^k]_2) for 0 <= k <= q,
```

for random a, a polynomial-time algorithm cannot output a scalar c and the target-group element `e(g1,g2)^(1/(a+c))`, with a+c nonzero, except with negligible probability. This is an assumption about the supplied distribution and both source groups; it is not silently replaced by plain discrete-log hardness.

The strengthened KZG batch-binding formulation in ASVC prohibits inconsistent openings on intersecting sets and gives an SBDH reduction.[^asvc] The argument below is its zero-prefix/single-position specialization, with the asymmetric groups and auxiliary tables made explicit. This proof method is existing cryptographic reasoning, not a novelty claim for ATS.

Use independent secrets for the primary and divisor-authentication keys, as in the current local generator. A width-B node needs powers through degree B for each. If an SRS exposes additional powers through degree D>B, the assumption must cover D, even when the derived node is smaller. The domain is smaller than p. Secrets must lie outside the integer evaluation domains. The local generator excludes all integers from 0 through its configured degree, which also satisfies this condition. Conditioning a uniform secret this way changes its distribution by at most the excluded-set size divided by p. A reduction can test those exclusions from the degree-one public point and abort on the excluded event.

Hash assumptions cover the actual byte-to-field map and the parameter-context hash separately. Collision resistance of SHA-512 as a byte-string hash is not by itself a proof of collision resistance after reduction modulo p. The latter map is explicitly assumed collision resistant on the domain-separated encodings used here. No unconditional or post-quantum security claim follows.

## Node game

The adversary receives correctly generated public parameters and outputs:

```text
old and new commitments C0, C1;
a preserved prefix length m;
an index i < m;
two unequal values y0, y1;
ordinary openings W0, W1 at i;
a prefix proof Q with its authenticated divisor.
```

It wins if both ordinary openings and the prefix verification accept. Commitments and values are adversarially chosen; the game does not require the adversary to reveal their complete polynomials.

For m=0 there is no eligible index. For m=B, the verifier requires C0=C1, so a win directly contradicts ordinary evaluation binding. Consider 0<m<B with the prescribed divisor `V_m=[Z_m(a)]_2`, where `Z_m(X)=product_(j=0)^(m-1)(X-j)`.

Set `D=C1-C0`, `W=W1-W0`, and `y=y1-y0`, which is nonzero. Acceptance gives

```text
e(D, g2) = e(Q, [Z_m(a)]_2)
e(D-y g1, g2) = e(W, [(a-i)]_2).
```

Let `T(X)=Z_m(X)/(X-i)`. Its coefficients are public and its degree is m-1, so `[T(a)]_2` is computable from the public powers. Dividing the equations and using bilinearity yields

```text
( e(Q, [T(a)]_2) / e(W, g2) )^(a-i) = e(g1,g2)^y.
```

Therefore the efficiently computable element

```text
R = ( e(Q, [T(a)]_2) / e(W, g2) )^(1/y)
```

satisfies `R=e(g1,g2)^(1/(a-i))`. Together with c=-i, it solves the assumed challenge. The reduction never divides a G1 point by an unknown scalar and never needs to extract the adversary's committed polynomial.

This proves the node game's conditional soundness for the prescribed divisor. It remains necessary to show that the received divisor is prescribed.

## Divisor authentication

The honest static table contains the canonical encodings of `[Z_m(a)]_2`, mapped to field values at integer positions m=0,...,B. Its authentication polynomial has degree at most B. The verifier pins its commitment and authentication key.

For a different received divisor, either its encoded field value differs from the honest table entry, giving two accepted different evaluations of the same authentication commitment at m, or the distinct encodings map to the same field value, giving a hash-to-field collision. The honest table opening needed for this comparison is public and available to the reduction.

Ordinary evaluation binding is also covered by the stated assumption. Subtracting two accepted evaluation equations with unequal values produces a source-group reciprocal witness; pairing it with the other generator produces the corresponding forbidden GT element. Thus no stronger polynomial-knowledge claim is required for these binding games.

This argument requires an authenticated commitment to the correct table. Letting the server choose the table commitment along with its proof would remove that condition. The current verifier stores the table commitment inside the pinned parameter context.

## Auxiliary parameters are public polynomial functions

The reduction must simulate everything an adversary receives without knowing the challenge secret. The intended tables meet that requirement because their entries are commitments to known polynomials:

| Component | Polynomial | Maximum degree |
|---|---|---:|
| Ordinary basis | L_i | B-1 |
| Diagonal update | (L_i-1)/(X-i) | B-2 |
| Prefix quotient update, j>=m | L_j/Z_m | B-1-m |
| G2 divisor | Z_m | B |
| Authentication commitment | Interpolation of encoded divisor hashes | B |
| Authentication opening | (F_auth-F_auth(i))/(X-i) | B-1 |

All indicated divisions are exact polynomial divisions on the stated indices. Their public coefficients and monomial SRS powers suffice to derive the points. The triangular recurrence is an alternative derivation of the same quotient polynomials. The context is a hash of serialized public values, so it adds no secret-dependent oracle.

`PrefixParameters::from_public_powers` now implements this derivation. It constructs coefficient polynomials, checks exact division remainders, commits them with public monomial powers, and derives the triangular table by its public recurrence. The local experimental constructor generates public powers and calls this same path. Independent tests compare every table component at small widths with direct secret evaluation, in addition to the existing independent polynomial/opening tests.

### Validation and provenance

`PublicPowers::from_points` accepts equal-length G1/G2 power lists with laboratory degree 1 through 256. It requires canonical generators, nonzero subgroup points, and checks the consecutive power equations deterministically. If the degree-one G1 point is a g1, its cross-group equation forces the degree-one G2 point to be a g2. Induction on the remaining checked equations then forces the supplied lists to be the corresponding powers of the same scalar a. This argument uses nondegeneracy and prime-order subgroups.

Those equations establish algebraic consistency. They do not establish that a was sampled properly, is unknown to an adversary, or was erased. Callers must authenticate the input lists and establish their setup provenance separately. The node derivation additionally rejects degree-one points corresponding to any evaluation-domain integer. Independently generated primary/authentication keys are still required by the stated reduction; the importer cannot infer independence of hidden scalars from point lists.

`GeneralParameters::from_prefix_parameters` assembles such nodes in leaf-to-root order, checks total capacity, and binds their contexts. There is no ceremony-specific file decoder, transcript verifier, or MPC implementation. Raw points are accepted through the Rust API; applications remain responsible for canonical wire decoding and limits before allocation.

### Accounted derivation costs

For one degree-B source, deterministic validation performs 2B-1 two-term pairing equations and O(B) subgroup checks. Two independent sources double those counts. Node-table derivation uses O(B²) field/group work and O(B²) retained group storage. Incoming powers occupy O(B) points and can be discarded after derivation, while their authenticated provenance should remain recorded externally. These setup costs are separate from append or query costs.

The square-capacity hierarchy therefore retains its O(N) table bound, and the linear-cache schedule retains O(N^(2/3)); input validation adds O(sum_l B_l) pairing equations when each level has separately sized sources. Reusing an already validated object does not require repeating its power checks. These statements do not authorize changing the independent-key assumption or claiming a constant-time ceremony.

Run `cargo run --locked --release --features algebraic --example public_setup_scaling` to measure local insecure power generation, deterministic validation, and public table derivation separately. The publicly seeded input in that example is a reproducible test fixture, not a production setup.

## Log games and composition

The verifier pins a parameter context, sizes, and the requested position. Consider two failure games:

1. **Inclusion disagreement:** two accepted inclusion proofs under one checkpoint claim different record byte strings at the same position.
2. **Prefix disagreement:** a consistency proof accepts between sizes m<=n, yet two accepted inclusion proofs at some i<m under its old and new checkpoints claim different record byte strings.

These are binding properties of accepted proofs. They do not assert that every commitment has an available underlying record sequence, or that the server knows that sequence. Availability and knowledge are different claims.

For inclusion disagreement, compare the two accepted paths. At a common parent commitment, different field encodings at the same child position contradict ordinary evaluation binding. Equal field encodings of different child objects contradict hash-to-field collision resistance. Otherwise the child commitments agree and the comparison descends. At the leaf, different record encodings imply the same alternatives. Global record index, byte length, child level, occupied length, and child commitment are included in the corresponding encodings.

For prefix disagreement, compare both inclusion paths with the consistency path. At a node whose old prefix ends between children, the prefix proof preserves all earlier full child positions. A disagreement at such a position gives the node game above; equal child encodings instead permit descent through a common child commitment, or expose an encoding collision.

If the queried position lies inside the old boundary's partial child, the consistency proof supplies old and new openings for that child. These must agree with the respective inclusion paths' child encodings: otherwise ordinary evaluation binding or the encoding hash fails. Once reconciled, the recursion repeats inside the two boundary child commitments. At the leaf there is no partial child left, and the node game covers the preserved record position. This reconciliation is necessary; simply trusting the boundary child commitments would leave a gap.

Every disagreement therefore yields a node/evaluation failure under some level's key or a collision in an encoding/context hash. A standard reduction can guess the relevant independently generated key, incurring a loss proportional to the number of keys/levels. This is a polynomial-loss asymptotic argument; no tight concrete security-bit estimate is claimed.

Changing the branching schedule does not change these games or the descent argument, provided all widths, capacities, and encodings are pinned and all domain points are distinct. The linear-cache schedule changes storage and timing, while using the same local equations.

## What is still unproved

The actual hardness of the stated asymmetric assumption, its concrete security for chosen capacities, public setup provenance, implementation conformance, and parser/resource behavior still need separate justification and review. The Rust tests compare finite instances with independent algebra and exercise malformed inputs. They are useful conformance evidence and do not prove these cryptographic properties.

The log also needs authenticated checkpoints and a mechanism for observers to compare views. A server can maintain two internally consistent histories for isolated clients. The binding games above do not promise to detect that network-level split view, establish record availability, or authorize submitted certificates.

[^asvc]: Tomescu, Abraham, Buterin, Drake, Feist, and Khovratovich. *Aggregatable Subvector Commitments for Stateless Cryptocurrencies*, Appendix C.1, Definition 8. https://eprint.iacr.org/2020/527
