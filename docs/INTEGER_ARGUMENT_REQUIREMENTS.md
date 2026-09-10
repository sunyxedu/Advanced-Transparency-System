# Integer arguments: extraction and modular checks

Research date: 2026-09-09. This note specifies what a future integer-commitment adaptation must establish. The following mathematical bounds are independent derivations. They are not security reductions for DewTwo or the newer modular PCS papers.

## The required statement is exact

The [prime-power prefix criterion](INTEGER_PREFIX_RELATION.md) uses canonical encodings E_a and E_b, alpha=q^K, and an authenticated old length m. A sufficient witness interface proves

```text
v(E_b-E_a) = alpha^m u over the integers,
u is an integer, and 1 <= v < alpha.
```

The fraction u/v then has reduced denominator below alpha, so the prefix agrees. Allowing arbitrary v loses this implication: every rational quotient has some numerator and denominator. Checking the displayed equality in a finite group or modulo a single challenge prime is also a different statement. A protocol must connect the extracted integer witnesses to the same committed canonical encodings, including when an adversary chooses historical endpoints adaptively.

Canonical digit and length bounds imply 0<=E_a,E_b<alpha^n when both vectors fit n positions. An honest preserved-prefix quotient has v=1 and |u|<alpha^(n-m). Witness bounds large enough for completeness can therefore still contain linearly many bits in n. The verifier's succinctness cannot be used to omit those bits from the prover's cost.

## What a random-prime check establishes

Let F be a fixed nonzero integer with |F|<2^B, where B is a positive integer. Let S be a nonempty finite set of distinct primes, each at least 2^t for a positive integer t. If k members of S divide F, their product divides |F|, so

```text
2^(kt) <= |F| < 2^B,
k <= floor((B-1)/t).
```

Consequently a uniform challenge ell from S satisfies

```text
Pr[F = 0 mod ell] <= min(1, floor((B-1)/t) / |S|).
```

This proof needs a fixed F before the challenge. It does not provide an extractor or bind any residues to a prior commitment. An unrestricted prover choosing F after seeing ell can choose F=ell whenever the allowed bit bound admits it. Thus a field identity test and a commitment proof cannot simply be combined without preserving the order of quantifiers.

For the prefix relation, the relevant integer is F=v(E_b-E_a)-alpha^m u. A concrete soundness calculation must bound this F using the actual extracted witnesses. If residues of rational numbers are used, primes dividing their denominators need separate treatment. If the verifier explicitly rejects noninvertible denominators, those challenges affect completeness; if an argument conditions on invertibility, its probability calculation must account for that conditioning. No such details follow from the word “modular.”

For example, the bounds |E_b-E_a|<alpha^n, 1<=v<alpha, and |u|<alpha^(n-m+1) give |F|<2 alpha^(n+1). One may use the integer bound B=2+(n+1)ceil(log2 alpha) in the displayed estimate. This is a conservative algebraic bound for these hypothetical witnesses, not a proposed parameter selection. It shows explicitly where record count and exponent size can enter a concrete error calculation.

Even perfect rejection of nonzero F would leave several obligations: extraction of u and v, canonical encoding binding, the strict denominator range, compatible positional openings, authentication of lengths and parameters, and a sound interactive or noninteractive transcript. The arithmetic [Rust screen](../benchmarks/integer-append/README.md) implements none of those proof components.

The subsequent [digit lemma](INTEGER_DIGIT_RELATION.md) gives a concrete positional interface: an exact digit equation with a rational low remainder in [0,alpha^i) is sufficient if the rational tail has denominator at most floor(alpha/q). It proves this bound sharp and shows that the witnesses are then forced to be the true integers. Thus rational extraction is not inherently insufficient; its exact denominator and range guarantees decide whether this adaptation is valid.

The later [bounded-rational prefix analysis](RATIONAL_PREFIX_RELATION.md) removes the canonical-lift requirement from the one-way prefix implication under an explicit coefficient-height bound. It also checks that the displayed DewTwo coefficient scale satisfies this sufficient inequality. The positional interface still needs separate work: field coefficients of a rational encoding need not equal its ordinary integer radix digits.

The [coefficient-window follow-up](COEFFICIENT_WINDOWS.md) now supplies a shared algebraic interpretation for inclusion, consistency, and checkpoint extents. A symmetric window identifies an auxiliary prefix's selected coefficient, which the quotient relation transfers to the target. This resolves the arithmetic representation mismatch under the stated bounds; a simultaneously sound proof backend and favorable full costs are still missing.

## Primary-source review and its limits

Reading depth for [DewTwo](https://eprint.iacr.org/2025/129.pdf) now includes the indexed overview in Section 4.3, Definition 7.3 and Theorem 7.4 on PDF page 31, rational-coefficient extraction steps on page 53, the TPoKEDEx cost discussion on page 69, and author slides. Theorem 7.4 states integer-witness knowledge soundness for arithmetic-circuit predicates under modular consistency and strong RSA. The cost discussion counts integer bit length. The complete extraction and composition proofs have not been reviewed.

The [publisher notes](https://link.springer.com/chapter/10.1007/978-3-032-01887-8_18) distinguish the interactive assumption claim from heuristic noninteractive conversion. A denominator bound for polynomial-coefficient hints does not automatically apply to a new prefix quotient. Similarly, the vector-commitment setup in Definition 7.3 cannot be replaced by several existing log commitments under a shared generator without a composition argument. No compatible prefix extractor or implementation is claimed here.

The newly indexed stitching discussion on PDF page 70 addresses linking component commitments through extraction and an adaptive-root argument. Its full reduction and applicability to the proposed log relation have not been checked. The introductory square-decomposition discussion on page 5 also confirms that short range witnesses can carry substantial construction costs.

The author's separate [ark-guo repository at revision 17aeaac](https://github.com/alireza-shirzad/ark-guo/tree/17aeaac2e0f592b874370025936a7a192f810800) was inspected as a possible implementation lead. Its class-group composition and exponentiation routines are placeholders, and its manifest uses `rug`. It was not built or added as an ATS dependency and does not supply the missing proof implementation in the inspected source tree.

[Relaxed Modular PCS from Arbitrary PCS and Applications to SNARKs for Integers](https://eprint.iacr.org/2026/347), revised 2026-08-21, describes a generic transformation from ordinary PCS and a tensor-code instantiation with logarithmic proof and verifier costs in N+B. Only its abstract and metadata were accessible. Its exact relaxed semantics, extraction, and commitment-switching costs have not been reviewed. The revision note says an NTT check was removed although the abstract still mentions one; this note does not rely on that feature. The paper is a relevant lead, not an established realization of the exact interface above.

[Aegon: Self-Auditable Key Transparency](https://eprint.iacr.org/2026/1681), revised 2026-08-15, describes update-dependent epoch work, sharding, historical proof caching, and a Rust implementation. Only the abstract and metadata were reviewed. This is newer key-transparency prior art; its dictionary auditing claims do not by themselves give a common-model comparison for chronological CT logs with arbitrary historical queries. No implementation or reported benchmark has been independently reproduced here.

The source access limits leave protocol questions unresolved. They do not justify filling in a verifier from an overview or claiming that a published scheme fails. The demonstrated [integer-prefix lemma](INTEGER_PREFIX_RELATION.md) and the measured [append arithmetic](INTEGER_COMMITMENT_SCREEN.md) remain useful, separately scoped results.

## New accumulator lead, 2026-09-10

The publisher abstract for [Morphic Accumulators and Applications](https://link.springer.com/chapter/10.1007/978-3-032-35424-2_16), CRYPTO 2026, describes homomorphic group encoding before unknown-order accumulation. It states division intractability under a subset-product variant in the generic group model, and linear-prover range and polynomial arguments with constant proof size. Publisher note 3 explicitly distinguishes streaming subset factors from materializing their entire integer product. The subsequent [binary-mask study](MORPHIC_LOG_RESEARCH.md) inspects the author's slides and implements the streamed arithmetic in Rust. It identifies a conditional log interface and accounts for positional bases, masks, and historical query work. The full proof and required extractor remain unreviewed; this is not an adopted backend or a measured log improvement.
