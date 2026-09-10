# Coefficient commitments: setup and prefix audit

Research date: 2026-09-09. Status: construction analysis with executable counterexamples for unsafe integrations. No coefficient-based log backend has been added. This initial audit does not establish a SOTA result. A [subsequent analysis](COEFFICIENT_PREFIX.md) gives a conditional prefix reduction with an explicit Algebraic Group Model restriction and a local arithmetic cost screen; it does not establish security on the same terms as the current KZG backend.

## Why consider a different basis?

The implemented [forest](FOREST_RESEARCH.md) retains quadratic public quotient tables at each node width. Public precomputation accelerates its prover but does not change verification. A coefficient commitment is a plausible alternative because its elementary update bases are shifts of one sequence of powers, potentially reducing public point storage from O(B^2) to O(B) at width B.

The relevant prior art is the coefficient vector commitment underlying [Pointproofs](https://eprint.iacr.org/2020/419.pdf), Sections 1.3 and 4.1. Its setup deliberately omits one G1 power. Its single-position opening is one group element, while its verifier uses a position-dependent G2 power from a linear-size public table. These requirements matter when composing it with another commitment scheme. Pointproofs' published construction is not the unsafe integration examined below.

For this study, use zero-based positions and an overall exponent bound q>=B. Write `[a]_1=a*g1` and `[a]_2=a*g2` in additive source groups, and write the target group multiplicatively. The reindexed local relation is

```text
C       = sum_{j=0}^{B-1} v[j] [tau^(j+1)]_1
W_i     = sum_{j != i} v[j] [tau^(q+1-i+j)]_1
A_i     = [tau^(q-i)]_2
T       = e([tau]_1, [tau^q]_2)

e(C,A_i) = e(W_i,g2) * T^v[i].
```

The source-group setup contains powers 0 through 2q except q+1 in G1, and powers 0 through q in G2. Including the public generators gives 2q G1 and q+1 G2 points under this counting convention. The missing point is `H=[tau^(q+1)]_1`; T is available in the target group, which is a different object.

The test helper implements only this local equation. It is not a log verifier, wire format, setup importer, aggregate-proof implementation, or endpoint-validation protocol. Its code is confined to [an integration test](../tests/coefficient_setup_hazards.rs).

Validation at the time of this initial audit: the full stable-Rust suite passed 36 tests with all features enabled. The three counterexample tests also passed on the declared Rust 1.85 minimum version, and Clippy passed with all targets/features and warnings denied. The then-current implementation matched the precomputation artifact's source fingerprints. Later comparator changes and the separate coefficient screen do not alter those historical measurements.

## Counterexample 1: complete powers expose the missing point

Suppose a complete KZG powers table using the same tau is published far enough to contain H. Given any valid opening `(C,i,v,W)`, choose another value v' and compute

```text
W' = W + (v-v') H.
```

Then

```text
e(W',g2) T^v' = e(W,g2) T^(v-v') T^v' = e(W,g2) T^v.
```

Both different values pass under the same commitment and position. The calculation uses public group arithmetic; it does not require recovering tau, finding a hash collision, or exploiting malformed points. In particular, v and v' can be hashes of two independently chosen record strings.

The first test builds a powers table accepted by this repository's `PublicPowers::from_points`, derives the proposed punctured view, and demonstrates the conflicting opening at every position of a width-four vector. The forged points pass curve and subgroup checks. The forgery function receives only an honest witness, the two field values, and the exposed point; the deterministic test setup seed is not an input to it.

There is no contradiction with the current KZG setup validator: complete powers are appropriate for that primitive. Validation does not make them appropriate for a different primitive whose binding relies on an omitted power. Removing H from a local Rust vector cannot retract H from an already published setup.

## Counterexample 2: different local holes do not compose

A width-two coefficient setup omits `[tau^3]_1`. A width-four setup omits `[tau^5]_1` but includes `[tau^3]_1`. If both use the same tau and both parameter sets are public, the second supplies the first one's forbidden element. Applying the previous formula forges a width-two opening.

The second test demonstrates this directly using the point obtained from the larger punctured setup, rather than from the complete source table. Thus separately checking that each local array has a missing entry is insufficient.

Independent setup secrets avoid this particular cross-width disclosure. Another possible design uses a single global bound q and the same missing exponent q+1 at every level, with all shorter vectors embedded under that bound. Either choice changes parameter construction and its composition requirements. Neither by itself proves the prefix relation or establishes an efficient general transparency log. Reusing an externally available complete same-secret SRS would still defeat the shared-hole approach.

## Counterexample 3: the prefix divisor is shifted by one

This candidate's record at position j is the coefficient of X^(j+1), not X^j. For m preserved records, honest append-only evolution requires the difference polynomial to have no coefficients of X through X^m. The honest divisibility relation is therefore

```text
F_new(X)-F_old(X) = X^(m+1) Q(X),
e(C_new-C_old,g2)  = e([Q(tau)]_1,[tau^(m+1)]_2).
```

Using X^m incorrectly preserves only the first m-1 record coefficients. To see this, change old position m-1 by delta!=0 and append value a at position m. The difference is

```text
D(X) = delta X^m + a X^(m+1).
```

The wrong test accepts the publicly computable quotient `delta*g1+a*[tau]_1`. Both endpoints also have honest, valid single-position openings to different old records. This supplies the full local prefix-disagreement counterexample, rather than merely a bad polynomial identity.

The third test covers m=1,2,3 under a width-four punctured setup. It verifies the conflicting endpoint openings, acceptance by the wrong divisor, rejection of that quotient by the corrected divisor, and acceptance of a genuine extension by the corrected divisor. Honest opening and quotient generation in this test never reads the missing power.

Correcting the exponent eliminates this counterexample. It is not a complete soundness proof. Group equality is not automatically an assertion about coefficients of a bounded polynomial chosen by a malicious prover. A separate prefix-disagreement reduction must connect the divisibility equation, the two endpoint openings, and the actual setup distribution. Assuming algebraic representations without saying so would introduce an additional model requirement.

The [follow-up reduction](COEFFICIENT_PREFIX.md#prefix-disagreement-where-agm-enters) states that requirement explicitly. It uses a nonzero residual polynomial to recover the challenge secret from algebraic representations. The argument does not remove the model restriction or imply security for unrestricted group outputs.

[PointProofs, Revisited](https://iacr.org/submit/files/slides/2022/asiacrypt/asiacrypt2022/314/slides.pdf), by Libert, Passelègue, and Riahinia, strengthens the published scheme's binding analysis without changing the scheme. The authors' slides were inspected here; their full proof was not reproduced. Its result must not be silently extended to the new divisibility relation proposed in this note.

## Cost assessment before integration

For a node with t occupied slots, coefficients permit a commitment update with one scalar multiplication. Updating all cached ordinary openings and prefix quotients still takes O(B) group work per inserted child. Keeping arbitrary historical rows still takes O(B^2) points for a full node. The proposed basis does not remove that historical-state term.

| Resource or obligation | Effect of this proposed replacement |
|---|---|
| Raw shared power storage | Potentially O(B), instead of a quadratic quotient table |
| Cached node update work | Still O(B) group work |
| Full node's historical rows | Still O(B^2) if maintained by the same method |
| Direct detached verifier parameters | O(B) G2 powers, instead of the existing constant-size local key |
| Position-dependent G2 value | Must be pinned or separately authenticated |
| Prefix soundness | Requires a new reduction; not inherited from ordinary binding |
| Cross-width setup | Must preserve the missing power across every public parameter set |
| Practical performance | No end-to-end benchmark or SOTA result established |

Under the forest's summable schedule, maximum width is on the order of N^(1/3), and the sum of widths has the same order. A direct implementation could reduce the prover's shared parameter storage order from N^(2/3) to N^(1/3), but would increase the detached verifier's parameter storage from O(h) to O(N^(1/3)). This is a tradeoff, not a combined improvement in all space costs. Historical authentication state would remain O(n+h), before parameters and raw records.

Authenticating the G2 table through a second commitment could reduce the verifier's stored table, but its openings, verification equations, setup work, and security composition must then be counted. The current ordinary KZG batch also benefits from an affine dependence on the evaluation index; position-dependent powers do not inherit that two-term reduction simply by replacing the node type. No faster-verification claim follows from reducing the prover's table.

The 2025 [Newton-interpolation subvector commitment](https://www.mdpi.com/2076-3417/15/2/554), by Xu, Gao, and Wang, is another relevant direction. Its publisher abstract and Table 1 were available through the indexed publisher page; a full proof review was not completed. The table gives O(n+l^2) for adding l elements while maintaining all current proofs, hence linear work for one addition, and O(n^2) for its stated all-proof update operation. Those claims do not supply constant append work or arbitrary historical proof retention. Its experimental speedups against aSVC were not reproduced here.

## Decision

Keep these counterexamples as tests and retain the implemented KZG forest while evaluating other constructions. A coefficient backend cannot be presented as secure by filtering a published same-secret powers table that exposes its missing element, as succinct by omitting its verifier parameters from accounting, or as append-only based only on an honest divisibility identity. The tests strengthen the construction audit; they do not establish the requested better theoretical and practical SOTA result.
