# Shared integer witnesses for prefix consistency

Research date: 2026-09-10. This follow-up makes the conditional knowledge interface in the [dual-number study](DUAL_NUMBER_HISTORY_RESEARCH.md) more concrete. It derives a shared-response protocol specialization, checks its extraction obligations, and implements two honest arithmetic algorithms in Rust. The result supplies neither a production cryptographic verifier nor the requested SOTA improvement.

## Source scope

Boneh, Bünz, and Fisch's [Batching Techniques for Accumulators](https://link.springer.com/chapter/10.1007/978-3-030-26948-7_20), CRYPTO 2019, supplies the relevant representation/preimage arguments. The accessed [46-page manuscript](https://cnews24.ru/uploads/316/31644c18a340147328830a8a2af33da7ecbcf4d6.pdf) has December 2018 PDF metadata; it is an independently hosted older version, not a verified copy of the final proceedings text. Section 3.4, Section 2.2, and Appendix A's representation and preimage extraction arguments were read. Its generic-group model uses a randomly encoded cyclic group with an unknown, uniformly sampled order. Representation bases are independent sampling-oracle outputs; admissible instances must have compatible generation histories. The extraction argument also supplies residue consistency under fresh challenges. These are stronger requirements than an unspecified integer-knowledge assumption. The entire manuscript was not audited, and no concrete security parameter recommendation follows from it.

[Agrawal and Raghuraman's KVaC](https://iacr.org/archive/asiacrypt2020/12491306/12491306.pdf), ASIACRYPT 2020, Section 2.1 explicitly gives the same two-component commitment, omitted-item opening, insertion, and opening-update equations used by the preceding study. That section was read in the 30-page conference PDF. Its later security games and proofs were not fully audited. This independently confirms that the underlying arithmetic and insertion functionality are prior art.

Both downloaded files are fingerprinted in the measurement artifact. The direct ePrint copy was unavailable. The analysis below states its additional hypotheses explicitly instead of assuming that the old manuscript establishes a complete multi-version log theorem.

## Specialization to two prefix equations

Write the old root as (U,C), the new root as (V,W), and the shared integer witness as (a,d). The desired relation is

```text
V = U^a,
W = C^a U^d.                                      (1)
```

All group elements belong to the same abelian group. Choose independently sampled representation bases h_a,h_d through the approved setup. The following is the specialization studied here:

```text
First message:  Z = h_a^a h_d^d.
Challenge:     fresh prime ell, sampled after the statement and Z are fixed.
Division:      a = ell q_a + r_a, d = ell q_d + r_d, 0 <= r_a,r_d < ell.
Response:      Q_R = h_a^q_a h_d^q_d,
               Q_U = U^q_a,
               Q_C = C^q_a U^q_d, r_a, r_d.

Checks:        Q_R^ell h_a^r_a h_d^r_d = Z,
               Q_U^ell U^r_a = V,
               Q_C^ell C^r_a U^r_d = W.           (2)
```

The equations follow directly from Euclidean division. They also work with signed integers when division uses nonnegative residues and group inverses exist. The Rust honest prover below uses nonnegative suffix witnesses only.

With fixed-size group encodings and challenges, the prover sends four group elements and two short residues, independent of suffix length. The interactive challenge, root/context metadata, authentication and parameter certification are additional communication. Straight evaluation of (2) takes eight short exponentiations. This is a communication and verification calculation, not a fast historical proving algorithm.

The two target equations use the same residues and the same representation commitment. Independently proving that each equation has some integer solution would not establish (1) with the same a. Nor does treating the target as an element of G × G automatically instantiate a theorem for the original cyclic-group distribution.

## Conditional extraction through scalar coordinates

Here is a way to state the required composition without replacing the group distribution. Assume that the representation subprotocol admits an efficient extractor returning x*=(a*,d*) with

```text
h_a^a* h_d^d* = Z,
(r_a,r_d) = (a*,d*) mod ell
```

for fresh accepting executions, except for its stated failure probability. Require this property for the actual joint prover, its auxiliary information, its setup, and the complete acceptance predicate. Ordinary existence of a representation or a weaker extractor without fresh-residue consistency is insufficient for this step.

Define scalar homomorphisms phi_1(a,d)=U^a and phi_2(a,d)=C^a U^d, with targets y_1=V and y_2=W. If either target differs from phi_j(x*), choose one such coordinate before obtaining the next challenge and set

```text
H = y_j / phi_j(x*) != 1.
```

For a fresh accepting response with r=x* mod ell, let q*=floor(x*/ell), coordinatewise. Equation (2) then gives

```text
R = Q_j / phi_j(q*),
R^ell = y_j / phi_j(x*) = H.
```

Consequently, a successful joint prover with an incorrectly extracted coordinate yields an adaptive-root solver in the original group. Conditional on the residue-consistent extractor, compatible simulation, and adaptive-root hardness, x* satisfies both equations. This is a scalar-coordinate reduction; it does not assume G × G is itself sampled by the original cyclic-group generator. Sampling a fresh challenge after fixing H and preserving nonnegligible accepting probability are part of the reduction, not implementation details to omit.

The bases U and C need not be independent random representation bases for this algebraic step. They must be valid group elements fixed in the statement before the challenge, with a generation and auxiliary-input distribution covered by the assumptions. In particular, a malicious log's C cannot silently replace one of the independently sampled h bases. Authenticating a value supplied by another party does not establish a compatible generation history.

Combining this conditional extraction with the earlier opening-transport calculation gives the same disagreement theorem: transport an old opening using extracted a*,d*, then invoke adaptive position binding at the new root. This still requires correctly authenticated universe elements, injective index-prime assignments, record-encoding collision resistance, and a shared-parameter multi-version reduction. It does not extract all records or guarantee their availability.

A deployable construction also needs canonical group decoding and membership checks, group/setup identities, log identity, both sizes and roots, and encoding versions bound into the statement. Equal-size checkpoints must require root equality; the empty checkpoint and endpoint ordering need explicit rules. Fiat–Shamir requires a specified transcript, challenge distribution, and an applicable noninteractive security argument. The arithmetic code implements none of that protocol boundary. Generic-group extraction is not an unconditional security proof for concrete modular arithmetic.

## Two-pass quotient arithmetic without large witnesses

For suffix records (p_i,v_i), the honest witness is the dual-number pair

```text
(a,d) = product_i (p_i,v_i),
(a,d) * (p,v) = (a p, d p + a v).
```

The direct algorithm builds (a,d), divides both integers by ell, and evaluates all first-message and response powers. There are seven modular exponentiations, with exponents growing with suffix length. For t factors whose p_i have Theta(kappa) bits, materializing a alone requires Theta(t kappa) bits. A balanced construction reduces multiplication cost without removing this output size.

For a streaming alternative, maintain a=ell q_a+r_a and d=ell q_d+r_d. On a new factor (p,v), define

```text
c_a = floor(r_a p / ell),
c_d = floor((r_d p + r_a v) / ell).

q_a' = q_a p + c_a,
q_d' = q_d p + q_a v + c_d,
r_a' = r_a p mod ell,
r_d' = (r_d p + r_a v) mod ell.
```

For any fixed bases A,B, store F=A^q_a B^q_d and E=B^q_a. Their updates are

```text
F' = F^p E^v A^c_a B^c_d,
E' = E^p B^c_a.
```

The update uses old E. Apply it twice: (A,B)=(h_a,h_d) produces Q_R, and (A,B)=(C,U) produces Q_C and Q_U. The response pass maintains four group elements and two residues. Initially a=1,d=0, so all quotient powers are 1 and residues are (1,0), provided ell>=2.

The first message must precede the fresh challenge. A separate first pass starts from (E,F)=(h_d,h_a), updates E'=E^p and F'=F^p E^v, and outputs Z=F. It cannot simply use the eventual challenge-dependent response as its first message. After this pass, retain Z and perform the response pass over the same suffix.

If 0<=v<2^kappa and p<2^kappa, then c_a<p and c_d<p+v. All response exponent lengths are at most kappa+1 bits, and the remainder-times-factor temporaries use at most log2(ell)+kappa+1 bits. First-message work uses three exponentiations per record; the response recurrence uses twelve. Thus this explicit algorithm still processes t records and uses O(t kappa) ordinary binary group work. It trades growing integer witness storage for more group work, not for sublinear history access.

The persistent response state including Z occupies at most five group encodings and two challenge residues. This bound excludes the input stream, old/new roots, setup, temporary products and modular-exponentiation workspace. A server must supply the suffix twice or retain it. The benchmark retains all input records and all historical roots and therefore does not have constant total process memory.

No novelty is claimed for extending quotient-and-carry arithmetic to this representation. The purpose is to determine the exact costs of an honest prover for the compatible shared-witness interface.

## Rust validation and measurements

The [helper](../benchmarks/integer-append/examples/support/joint_prefix.rs) implements the direct algorithm, both streaming passes, and the three equation checks. The [runner](../benchmarks/integer-append/examples/joint_prefix.rs) compares full transcripts for historical intervals. These examples are separate from the ATS library and do not expose an untrusted proof API.

An exhaustive test enumerates 341 histories of length zero through four. For every prefix pair, three toy moduli and four challenges, it checks 55,068 transcripts against independently formed cofactor products and sums. It also checks the canonical residue bound. The reused historical arithmetic test passes as well. These checks validate arithmetic completeness, not extraction or computational hardness.

Release tests, Clippy with warnings denied, Rust 1.85 checking and formatting pass. The timed fixtures use odd 3,072-bit moduli, uncertified odd 257-bit factors, fixed bases 2 and 3, and a fixed 255-bit prime challenge. These choices deliberately supply no claim about the cryptographic setup distribution or challenge unpredictability.

The [measurement artifact](../benchmarks/joint-prefix-2026-09-10.json) records the completed process results and exact scope of each timing. Both methods include the first message and response arithmetic; the direct method includes full integer construction. Fixture and root-archive generation, warm-up and comparisons are excluded. The three equation checks are timed separately. Root-archive construction is recorded but this screen is not an end-to-end append benchmark.

The transcript encoding calculation is 1,600 bytes for four 384-byte group elements and two 32-byte residues. It excludes the interactive challenge and all authentication/context material. This is an honest transcript size, not a measured secure proof format. Neither that size nor bounded streaming state resolves the historical point-opening bottleneck documented by the preceding experiment.

Nine successful processes cover capacities 8, 32 and 128 with public seeds 1500–1502. Each process checks three historical intervals, with three alternating method pairs per interval. All 81 complete transcripts match exactly and satisfy all three equations. The middle repetition reverses capacity order. The machine is an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2 and Rust 1.98.1; the build uses the plain release profile without extra compiler flags. Host load is uncontrolled, every observation is retained, and no confidence interval is asserted. Seed changes also change the arithmetic fixtures.

The table reports medians of the three process medians. Witness bits are the combined lengths of the explicit a,d across seeds, not streaming memory or transmitted residues.

| Capacity | Old / new size | Explicit witness bits | Materialized, ms | Streamed, ms | Equation checks, ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 0 / 8 | 4,107–4,108 | 33.830 | 86.540 | 5.324 |
| 8 | 2 / 8 | 3,080–3,082 | 24.835 | 65.053 | 5.370 |
| 8 | 2 / 5 | 1,540–1,541 | 11.416 | 29.991 | 5.286 |
| 32 | 0 / 32 | 16,423–16,429 | 139.684 | 355.774 | 5.222 |
| 32 | 8 / 32 | 12,317–12,323 | 105.156 | 272.789 | 5.385 |
| 32 | 10 / 21 | 5,646–5,652 | 47.346 | 120.017 | 5.332 |
| 128 | 0 / 128 | 65,686–65,695 | 572.486 | 1,487.994 | 5.661 |
| 128 | 32 / 128 | 49,261–49,275 | 440.118 | 1,108.909 | 5.518 |
| 128 | 42 / 85 | 22,064–22,072 | 193.615 | 494.697 | 5.509 |

Streaming is slower in every measured pair. The median ratios in the table are about 2.5–2.6. The response-state calculation is 15,870 bits for five 3,072-bit elements and two 255-bit residues. It is an algebraic payload bound, not a heap measurement. Whole-process peak RSS ranges are 2.125–2.172 MiB, 2.172–2.188 MiB and 2.516–2.703 MiB at the three capacities. They include both methods, all roots, input pairs and validation and cannot establish a separate memory advantage for either method.

The artifact includes all commands, raw process reports, six source/build fingerprints, both paper fingerprints and the excluded pilot's identity. This closes the honest transcript-arithmetic question for the measured fixtures. The outstanding research problem is shared historical proving state with better total time and space, together with a complete security reduction under a justified concrete setup. Short responses and bounded temporary state have not supplied that result.

## Follow-up: what a fixed-challenge prefix archive can reuse

There is an exact reuse identity for part of the response. For one fixed prime ell, suppose an archive stores, at each global prefix k,

```text
A_k = g^floor(P_k/ell), B_k = g^floor(D_k/ell),
s_k = P_k mod ell,     t_k = D_k mod ell.
```

For a suffix [m,n), assume s_m is invertible modulo ell. Its witness residues can be recovered from two entries:

```text
r_a = s_n / s_m mod ell,
r_d = (t_n - t_m r_a) / s_m mod ell.
```

Take canonical residues in [0,ell). The target-equation responses from (2) are

```text
Q_U = A_n / (A_m^r_a g^floor(s_m r_a/ell)),
Q_C = B_n / (B_m^r_a A_m^r_d g^floor((t_m r_a+s_m r_d)/ell)).
```

To verify these identities, substitute P_n=P_m a and D_n=D_m a+P_m d, split a,d into quotients and residues, and divide the remaining P_m r_a or D_m r_a+P_m r_d by ell. These are exact integer carry identities before taking group powers. If s_m is not a unit, the residue recovery formula is unavailable and needs a different path.

Once this challenge-specific archive exists, those two response components use a constant number of short powers and two checkpoint lookups. Building the archive still scans the global history, and another fresh challenge generally requires another archive. More importantly, these formulas do not produce the interval's representation commitment Z or its response Q_R, and do not produce historical point openings. Selecting challenges before the first messages would change the required knowledge protocol. This is a useful partial reuse identity, not a sublinear prover or a new measured implementation.

The [polynomial-projector study](PROJECTOR_PREFIX_RESEARCH.md) investigates a separate route using additive subvector proofs, including the costs of actually retaining every historical proof cache.
