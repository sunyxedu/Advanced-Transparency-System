# Static parameter authentication and mask setup

The [binary-mask construction](MORPHIC_LOG_RESEARCH.md) still needs a compatible extractor and an efficient historical prover. This follow-up separates parameter lookup from parameter correctness and implements a smaller-workspace method for generating its hypothetical static complement table. Neither result supplies the missing cryptographic primitive or establishes superiority over general transparency logs.

## Two obligations for a parameter table

Let a public context contain a capacity N, digit width b, group descriptions, bases, and canonical encodings. Write F(context) for the deterministic table containing positional bases and mask digests. Its rows can combine the O(N) entries needed for the extent, excluded-block, and suffix mask families. Two logically separate assertions arise:

1. The returned row is the row committed at the requested index.
2. The committed table is F(context).

A binding vector commitment addresses the first assertion. It does not establish the second merely by accepting an opening. For example, the positional entry must actually be B_i=g^(2^(bi)); authenticating an arbitrary supplied group element at index i does not establish that equation.

Here is a conditional lookup compiler. Compute F(context), canonically encode each row with its context identity and index, hash the encoding if needed, and commit to that fixed vector. Authenticate the resulting commitment and verifier key as part of the public parameters. A query supplies the row and an ordinary vector opening. Given a correctly generated and authenticated table commitment, acceptance of a different row implies either a contradictory vector opening or an encoding-hash collision. This follows by comparing the supplied opening with the honest opening of F(context) at the same index. The argument requires the vector commitment's appropriate adaptive binding property; length, index, and context checks remain part of verification.

Consequently, small verifier state is possible under additional assumptions. It does not require every client to download the whole table. The existing [static divisor-table adapter](GENERAL_LOG_RESEARCH.md#authenticating-the-divisor-table) already uses this approach for another candidate. Its setup, table entries, opening witnesses, public parameters, and any assumptions introduced by the vector commitment must still be counted. A constant-size opening says nothing by itself about the cost of creating or maintaining all the openings.

The correctness assertion can instead be established by a verifier's one-time derivation, an explicitly trusted authenticated parameter-generation process, or an additional proof of the deterministic computation. Each choice has costs. An ordinary hash path supplies lookup authentication but does not prove the computation either. For the strong-root reduction in the binary-mask note, the complete auxiliary parameter distribution and any extractors must remain efficiently simulatable from the reduction's challenge. A separate table commitment cannot silently discharge that composition requirement.

## What the accessed proof systems provide

[Bitansky, Harsha, Ishai, Rothblum, and Wu](https://www.cs.utexas.edu/~dwu4/papers/DPP.pdf), FOCS 2024, give a compact generic-group argument using a dot-product proof. In the accessed revision, Construction 7.6 has four messages and Theorem 7.7 explicitly uses **non-reusable preprocessing**. The verifier retains a secret scalar and reveals its query randomness after the prover's commitment. The paper treats reusable designated-verifier SNARGs separately under linear-only encryption. Section 1.3 corrects earlier concrete estimates; Section 7.2 includes query-evasiveness and adversary-work terms in the soundness bound. The construction, theorem statement, revisions, and concrete-parameter discussion were read; the full 83-page paper was not audited.

For ATS, this means that the small online message cannot be installed as a persistent, publicly verifiable parameter certificate using that theorem alone. A precommitted simultaneous batch and arbitrary later historical queries are different interfaces. A suitable reusable public compiler remains an additional construction obligation.

[Hoffmann, Hubáček, Kamath, Klein, and Pietrzak](https://iacr.org/archive/crypto2022/135070211/135070211.pdf), CRYPTO 2022, prove repeated q-th powering with statistical soundness for q equal to a primorial. Their Theorem 1's limiting-coin analysis, with its stated final-power parameters, gives error t/B^rho for t halving rounds; finite challenge lengths require the separate parameter analysis. Section 3 batches different exponent lengths, with additional statement-dependent work and communication. The introduction, basic protocol, theorem statement, and batching construction were inspected, not a full security audit.

This is relevant to basis correctness, but changing binary powering to that radix also changes the encoding and mask-composition obligations. It does not directly provide a short certificate for our existing binary masks. Statistical correctness of a group computation would still leave record binding, parameter authenticity, and the bit-extraction argument to establish.

[Freitag and Komargodski](https://drops.dagstuhl.de/storage/00lipics/lipics-vol267-itc2023/LIPIcs.ITC.2023.4/LIPIcs.ITC.2023.4.pdf), ITC 2023, Theorem 4, bound statistically sound one-message repeated-squaring proofs with a straight-line generic-group verifier. Informally, k supplied group elements require parallel verification time Omega(T/(k+1)), or the accompanying information enables factoring. Their recursive extension has a round/communication tradeoff. Section 2.2, Definition 3, the theorem statement, and the surrounding model discussion were read; the conference version refers elsewhere for the full theorem proof.

Substituting T=bi identifies a constraint on this particular route to verifying B_i. The result is not a lower bound for every parameter certificate: its group model, statistical soundness, interaction, and setup conditions matter. In particular, it must not be applied automatically to a computational argument, a Fiat–Shamir transcript, a non-generic proof system, or an already authenticated correct setup table. Nor is it a universal lower bound for transparency logs.

The author page for [HACC](https://scottocs.github.io/) lists *HACC: A Scalable Hierarchical Accumulator with Sublinear Cost for Large Dynamic Sets*, ePrint 2026/1407. The full paper was unavailable in this review. No complexity, security, or implementation comparison is inferred from the title or secondary summaries.

## Complement tables with linear product workspace

The following is our arithmetic derivation and implementation, not a claim about the accessed papers' setup algorithms or a new accumulator security theorem.

Suppose block i contributes a public nonnegative integer factor s_i, such as the product of its b canonical group representatives. For an accumulator base u modulo A>1, define

```text
P = product_(0 <= i < N) s_i,
D = u^P mod A,
K_i = u^(product_(j != i) s_j) mod A.
```

The empty product is one. We want the full digest and all N complement digests. No primality, pairwise coprimality, or invertibility is needed for this arithmetic task. Those conditions must be assessed separately in any cryptographic use.

A standard balanced product tree stores each subtree's integer product. At a node whose index set S is split into L and R, let

```text
P_L = product_(i in L) s_i,  P_R = product_(i in R) s_i,
outside_S = u^(product_(i outside S) s_i).
```

Then

```text
outside_L = outside_S^P_R mod A,
outside_R = outside_S^P_L mod A.
```

At leaf i, outside_S is precisely K_i. Starting with outside_all=u proves the traversal invariant by induction, including zero factors. It also shows that either scheduling method below returns identical digests.

**Retained tree.** Construct and retain every product, then propagate the outside values down the tree.

**Recomputed products.** Construct the full product with a depth-first balanced multiplication and compute D. Release that product. At each internal traversal node, recompute its two child products, derive the two outside values, and release both products **before descending**. No ancestor's integer product remains resident during that descent. The right child's group value can wait on the recursion stack while the left child is processed.

Let w_i=max(1,bitlength(s_i)) and W=sum_i w_i. A subtree product has at most the sum of its leaf weights in integer bits. During a depth-first product computation, retained operands and the newly formed product together use at most twice that weight. Induction handles the period when the left result is held while the right is constructed. Releasing the two child products before either recursive traversal therefore gives a peak of at most **2W bits of explicit product payload** for the recomputed method.

This bound includes the leaf copies and explicit multiplication results tracked by the Rust helper. It excludes the original factor vector, group elements, integer headers, limb rounding, allocator capacity, and multiplication or modular-exponentiation internals. It is a mathematical payload bound, not a statement that process memory is exactly 2W bits. For factors of at most kappa bits, output and recursion storage add O(N sigma + sigma log N) bits for sigma-bit residues, before implementation overhead. Both methods also retain the same input factors. Here kappa bounds a whole block factor; for b representatives of kappa_rep bits, one can take kappa=b kappa_rep.

For N=2^h and factors at least two with Theta(kappa) bits, the retained tree has Theta(N kappa log N) product payload. The recomputed method has O(N kappa). The two methods perform the same **2N−1 modular exponentiations**, counting the full digest and both child transitions at each internal node. More strongly, the base/exponent pairs coincide node by node. At each depth, all child exponent lengths sum to O(N kappa), giving O(N kappa log N) binary-exponentiation multiplications, plus the full digest's O(N kappa). Fixed group size does not turn these long exponents into constant-cost operations.

Recomputation is not free integer work. At a power-of-two size, the retained tree constructs 2N−1 product objects, while the recomputed method constructs 2Nh+1, including cloned leaves. The corresponding integer multiplication counts are N−1 and Nh−N+1. These follow by summing the balanced child constructions over the h traversal depths.

If M(x)/x is nondecreasing, conservative integer-multiplication upper bounds are O(M(N kappa) log N) for the retained tree and O(M(N kappa) log^2 N) for recomputation. Under a power-cost model M(x)=Theta(x^alpha) with fixed alpha>1, geometric summation sharpens both to O((N kappa)^alpha); recomputation then changes constants in that bound. This last observation is a conditional arithmetic cost calculation, not an assertion that the Rust dependency implements asymptotically optimal multiplication. A quasi-linear multiplication model requires its own logarithmic accounting.

The space improvement concerns temporary product storage during setup. It leaves the N output digests, their authentication, parameter distribution, and later query-proof generation as separate costs. It makes no improvement claim over optimized published accumulator setup algorithms.

## Rust checks and measurement scope

The standalone [example](../benchmarks/integer-append/examples/mask_complements.rs) and [helper](../benchmarks/integer-append/examples/support/complements.rs) implement both schedules. The exhaustive test checks 8,190 small cases against independently constructed complement products, including empty and odd-length inputs, zero/one factors, composite moduli, and nonunit bases. It also checks equal exponentiation counts and exponent-bit totals, and the recomputed payload bound.

Each measured process executes exactly one method. It constructs seeded binary-power representatives in one deterministic odd 3,072-bit modulus and computes the table in a separate odd modulus. The initial value base is a seeded power of two; it is an arithmetic fixture, not a certified unknown-order setup. Three table generations per process include all product construction, the full digest, complement digests, instrumentation, and release of product workspace in their timed region. Fixture generation, warm-up, result hashing, and validation are excluded.

Every table generation checks the full digest independently, checks K_i^s_i=D for all i, and compares first, middle, and last complement digests against direct omitted-factor products. Equality of those modular relations alone is not treated as a security argument. Canonically encoded whole-table hashes provide cross-process comparisons of the two methods. The small exhaustive test provides independent full-table arithmetic checks.

The measured one-bit blocks are setup test inputs, not a deployed record-hash width. The input factor vector, N+1 output residues, validation temporaries, and arithmetic workspace remain in memory accounting. Whole-process RSS is collected separately for each mode, but includes validation and need not peak during the timed setup operation.

The [complete artifact](../benchmarks/mask-complements-2026-09-10.json) contains 18 successful processes and all 54 table-generation samples, with exact commands, resource reports, five source/build fingerprints, and fingerprints of the three primary PDFs. All 27 cross-method sample pairs have matching canonical whole-table hashes and identical exponentiation counts and exponent-bit totals. Validation performed 54 full-digest checks, 3,024 complement-equation checks, and 162 direct complement calculations. Release tests, Rust 1.85 checking, Clippy with warnings denied, and formatting passed.

Three public seeds, 1300–1302, produce one process per method and size. Mode order alternates, and the middle repetition reverses size order. The platform was an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2, and Rust 1.98.1, using the plain release build without extra target flags. A separate pilot was excluded. All recorded observations remain in the artifact; host load was uncontrolled and no confidence interval is asserted. Different seeds also change arithmetic inputs, so the following medians do not isolate host noise on a fixed input.

Times are medians of the three process medians. Payload ratios compare the tracked peak product bits for matched inputs; RSS ranges span the three whole-process observations.

| Blocks, one bit each | Retained, ms | Recomputed, ms | Product-payload reduction factor | Retained RSS, MiB | Recomputed RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 245.750 | 243.847 | 2.000 | 1.922–1.938 | 1.891–1.953 |
| 32 | 1,463.767 | 1,477.203 | 3.000 | 2.469–2.500 | 2.453–2.656 |
| 128 | 7,863.446 | 7,855.969 | 4.000 | 3.922–4.063 | 3.656–3.828 |

The runtime differences are small and mixed across matched process pairs; these measurements establish no reliable speed advantage. In the largest cell, recomputation uses lower RSS in each matched pair, but the smaller cells have mixed physical-memory results. The measured 4-fold product-payload reduction at 128 blocks is therefore not a 4-fold process-memory reduction.

The result is a verified setup-workspace improvement over the retained-tree implementation, with a separately charged integer-work tradeoff. Correct public parameters, adaptive bit extraction, efficient arbitrary historical proofs, and a complete security and performance comparison with SOTA remain unresolved.
