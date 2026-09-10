# Integer range summaries and historical witness transport

Research date: 2026-09-10. This study returns to the main historical-query bottleneck. It derives a compatible prefix relation for a known vector-commitment family, implements its integer range summaries and honest witness transport in Rust, and checks the costs hidden by a short tree path. It supplies no new SOTA construction or complete knowledge argument.

## Prior art and what was read

[Campanelli, Fiore, Greco, Kolonelos, and Nizzardo](https://research.protocol.ai/publications/incrementally-aggregatable-vector-commitment-techniques-and-applications-to-verifiable-decentralized-storage/campanelli2020.pdf), ASIACRYPT 2020, give incrementally aggregatable subvector commitments in unknown-order groups. Section 4.2 preprocesses block openings for one commitment, trading stored advice against disaggregation work. Sections 5.1–5.2 charge exponent bit lengths in aggregation. The second construction adapts Catalano–Fiore commitments, including authentication of index bases through a universe accumulator. Section 6.3 gives a common-subvector argument for the first construction; Section 6.1 distinguishes the knowledge primitive needed for adversarial bases. Those constructions, efficiency discussions, and argument interfaces were inspected, not the full security proofs.

[Tomescu's author exposition](https://alinush.github.io/2020/11/26/Authenticated-Dictionaries-with-Cross-Incremental-Proof-Disaggregation.html), joint work with Xia and Newman, also develops authenticated dictionaries and cross-commitment aggregation from the Catalano–Fiore family. It identifies append-only extensions as part of that line of work. Consequently, neither the underlying commitment nor interpreting its append updates as a log is claimed novel here. The author's exposition was read; its separate full paper was not available in this review.

Static block advice is not automatically a historical archive. Its openings refer to a particular commitment. Appending changes that commitment, so maintaining or reconstructing the advice for an arbitrary earlier version requires its own algorithm and storage accounting.

## A dual-number interpretation

Fix distinct index primes p_i with 2^ell < p_i < 2^(ell+1), values 0<=v_i<2^ell, and a base g in a suitable unknown-order group. For arbitrary records, v_i would come from a domain-separated record encoding. These are cryptographic requirements for a possible protocol, not properties asserted for every arithmetic fixture below.

For a set of indexed records I, define the polynomial

```text
F_I(t) = product_(i in I) (p_i + v_i t),
P_I = F_I(0),
D_I = F'_I(0) = sum_(i in I) v_i product_(j in I, j != i) p_j.
```

The empty pair is (P_empty,D_empty)=(1,0). For disjoint A and B, the product rule gives

```text
(P_A,D_A) * (P_B,D_B)
  = (P_A P_B, D_A P_B + P_A D_B).
```

This is multiplication in Z[t]/(t^2), the ring of dual numbers. It is associative and commutative. Position binding comes from assigning different p_i to different indices, not from the order of multiplication. Combining ranges must preserve those index assignments.

Define the prefix digest at size n by

```text
U_n = g^(P_[0,n)),
C_n = g^(D_[0,n)).
```

A log checkpoint must bind its size, both group elements, and the identities of the group and record/index encodings. The empty digest is (g,1). Historical checks must enforce the claimed index and endpoint bounds as well as those context identities.

This is the Catalano–Fiore-family representation discussed in the sources. Applying the product rule to one appended pair (p_n,v_n) gives

```text
U_(n+1) = U_n^p_n,
C_(n+1) = C_n^p_n U_n^v_n.
```

The right-hand side uses the old U_n. Three exponentiations with at most ell+1-bit exponents update the two group elements. At fixed cryptographic parameters, this root arithmetic is independent of n. Prime generation, index maintenance, authentication, and publication are additional costs.

For position i<n, let (P_omit,D_omit) describe [0,n) with i omitted. The honest point opening is

```text
S_i = g^P_omit,  L_i = g^D_omit.
```

The point equations are

```text
S_i^p_i = U_n,
L_i^p_i S_i^v_i = C_n.
```

They follow by multiplying the omitted pair by (p_i,v_i). The root, point equations, and update functionality belong to the prior-art family. The following transport calculation makes explicit the interface needed for a prefix argument.

## A conditional prefix relation from witness transport

For 0<=m<=n, an honest suffix has (a,d)=(P_[m,n),D_[m,n)) and satisfies

```text
U_n = U_m^a,
C_n = C_m^a U_m^d.                         (1)
```

Suppose an old point opening (S,L) at i<m satisfies

```text
S^p_i = U_m,  L^p_i S^v = C_m.
```

Given any integers a,d satisfying (1), form

```text
S' = S^a,
L' = L^a S^d.
```

Then, in the same abelian group,

```text
(S')^p_i = U_m^a = U_n,
(L')^p_i (S')^v
  = (L^p_i S^v)^a (S^p_i)^d
  = C_m^a U_m^d = C_n.
```

Thus every accepted old point opening can be transported into an opening of the **same value** at the new checkpoint. Negative integer exponents are allowed in this abstract calculation when elements are valid units. Honest suffix witnesses in the implementation are nonnegative.

This yields a conditional disagreement-security theorem. Assume an efficient, jointly valid knowledge extractor for an accepted proof of (1), returning polynomial-bit-length a,d. Also assume adaptive position binding of the point-opening scheme under the actual shared parameters and all exposed authenticated universes. If an accepted prefix proof accompanies conflicting old/new point openings at an old index, extract a,d and transport the old opening. The result contradicts position binding at the new checkpoint. Apart from extraction failure, a successful prefix disagreement therefore produces a point-binding violation. Record-level disagreement additionally requires the selected encoding's collision resistance.

The transport implication does **not** require proving that the extracted a is the canonical suffix prime product. Any jointly extracted a,d satisfying both equations suffice for this reduction. Canonical suffix pairs supply honest completeness. This reduces the proposed prefix interface to a shared integer-representation argument, rather than the hypothetical bit-selection extractor required by the [morphic-mask route](MORPHIC_LOG_RESEARCH.md).

Several qualifications are essential. The same a must satisfy both equations; separate exponent-knowledge assertions do not automatically establish that. The old commitment C_m can be adversarial, so a proof theorem restricted to fixed setup bases is insufficient. The extractor and point-binding reduction must compose under the same setup and adaptive transcript. A fixed-length binding theorem alone is not yet a concrete bound for all adversarially chosen historical endpoints: one must supply the shared-parameter simulation and account for any reduction loss.

Most importantly, U_n must be the correctly generated and authenticated universe for the claimed prefix of index primes. Letting a malicious log choose it freely does not satisfy the underlying position-binding assumption. Precomputed universe tables, their authentication, or an alternative certified generation process must be charged as described in the [parameter study](PARAMETER_AUTHENTICATION_RESEARCH.md). A signed checkpoint alone does not prove this deterministic computation. The Rust screen supplies none of these cryptographic components.

This theorem concerns contradictory point openings across a claimed prefix transition. It does not extract the complete log or establish data availability, freshness, or checkpoint authenticity. No concrete total security error is claimed for an unimplemented argument.

## Why a short range path is insufficient

The integer pair (P,D) is a perfectly composable range summary. Its size is not constant. For r>=1 records under the prime/value bounds above,

```text
2^(ell r) < P < 2^((ell+1)r),
0 <= D = P sum_i(v_i/p_i) < r P.
```

In particular, P alone has Theta(r ell) bits. D needs at most (ell+1)r+ceil(log2 r) bits. A representation that explicitly returns this pair must materialize that many product bits, even if its range decomposition visits only O(log N) nodes. It cannot claim constant-cost composition of machine-sized scalars.

The Rust range index stores only completed dyadic intervals. An append inserts a leaf and combines the ancestors that become complete, while unfinished intervals remain absent. Every historical range can then use its canonical cover. At full power-of-two capacity N, each tree level stores Theta(N ell) bits of products, so the retained integer summaries occupy Theta(N ell log N) bits. The derivative components fit the same asymptotic bound. Input records and the two-group-element root archive are separate.

Each completed parent uses three integer multiplications and one addition. If multiplying s-bit integers costs M(s), the total multiplication upper bound across N appends is

```text
O(sum_(j=1..log2 N) (N/2^j) M(2^j (ell+2))).
```

This index work must be added to the three short group exponentiations per root append. Counting only root arithmetic would hide the cost of maintaining the historical index. For a power-cost model M(s)=Theta(s^alpha), alpha>1 fixed, the sum is O(M(N ell)); its amortized cost is not constant in N. Other multiplication models require their corresponding sum.

For a point opening at version n, the omitted pair contains n−1 records. Constructing the two group elements by ordinary binary exponentiation uses O(n ell) group multiplications. Caching the pair's factors or visiting logarithmically many nodes does not reduce those exponent lengths. Likewise, sending the explicit a,d for a long prefix interval has linear integer communication; a succinct knowledge argument remains necessary.

## A precise limitation on merging only group summaries

It is tempting to replace each long integer pair by its group digest (g^P,g^D), and then use the same range-composition algorithm. The following algebraic reduction identifies what a general digest-only merger would have to do.

Suppose a procedure, given only valid digest pairs for arbitrary nonnegative integer pairs, returns the digest of their dual-number product. On inputs (X,1) and (Y,1), where X=g^a and Y=g^b, its first output would be g^(ab). Such a procedure solves computational Diffie–Hellman in the same group. Plain multiplication of the inputs instead produces g^(a+b). This is a reduction for the stated general interface, not an assertion that the existing strong-RSA assumptions automatically imply every desired CDH assumption.

The scope matters: the reduction allows arbitrary mathematically valid digest inputs and supplies no factorization of a or b. It is not a lower bound for the special family of indexed prime products with additional preprocessing, for a merger given integer exponents, or for a different proof primitive. It explains why the proposed replacement cannot be justified merely by associativity of the integer summaries.

There is a related limitation for the [streamed quotient response](MORPHIC_LOG_RESEARCH.md#exact-streamed-quotient-arithmetic). Suppose a general merger accepts only (g^P,g^floor(P/q),P mod q) for two arbitrary nonnegative integers and returns the corresponding quotient witness for their product. Given X=g^a and Y=g^b, the triples (X^q,X,0) and (Y^q,Y,0) represent P=qa and Q=qb. The merger returns g^(qab). Calling such a merger for two coprime allowed challenges q_1,q_2 and applying Bezout coefficients recovers g^(ab). This again concerns a general summary-only interface, not the actual morphic subset family or a certified-input protocol. No such merger is implemented or assumed secure.

## Rust conformance and experiment

The [helper](../benchmarks/integer-append/examples/support/dual_history.rs) implements balanced integer products, the completed-interval index, root updates, point equations, and honest prefix/witness transport. The [runner](../benchmarks/integer-append/examples/dual_number_history.rs) measures the root and index appends and compares indexed historical point generation with direct balanced reconstruction.

One exhaustive test enumerates 341 small histories using distinct small primes. It compares every range and omitted pair with independent cofactor sums. Across three toy moduli, it checks 8,988 point openings, 13,767 historical prefix pairs, and 17,484 transported point openings. These are exact arithmetic conformance checks, not hardness evidence or an audit of a cryptographic verifier.

Measured fixtures use an uncertified odd 3,072-bit modulus, distinct odd 257-bit factors, and 256-bit values. The factors are **not certified primes**. Each process charges every root and integer-index append, retains all historical roots, and checks selected roots against independent balanced reconstruction. Queries cover the first record halfway through the history, the middle record in the current history, and the last record. All small historical positions and prefix pairs are covered by the exhaustive test; the timing sample is not a claim about a favorable query distribution.

Each query has three alternating method pairs. Both methods construct the same integer opening exponents and perform the same two long modular exponentiations. Point-equation checks are timed separately, after exact pair and group-opening equality. Three prefix intervals also check the full integer transport equations; their integer witnesses are not succinct proofs. Whole-process RSS includes both query methods, the index, input factors and values, the root archive, and validation.

The [complete artifact](../benchmarks/dual-number-history-2026-09-10.json) records nine successful processes, all 81 paired point-query samples, 27 integer prefix transports, and 54 independent root checks. Every compared integer pair and two-element point opening matched exactly. It includes exact commands, raw resource reports, five source/build fingerprints, and the fingerprint of the accessed 76-page paper. Release tests, Rust 1.85 checking, Clippy with warnings denied, and formatting passed.

The public seeds are 1400–1402. The middle repetition reverses capacity order, and query-method order alternates within each process. The machine was an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2, and Rust 1.98.1, with no extra compiler target flags. The excluded pilot was separate from the recorded runs. Host load was uncontrolled; all observations are retained, and no confidence interval is asserted. Seeds change arithmetic inputs as well as providing fresh processes.

Point times below are medians of the three process medians. The cover count refers to cached nodes; exponent bits are the sum of the two explicit opening exponents across the three seeded inputs.

| Capacity | Historical version / position | Cover nodes | Opening exponent bits | Indexed total, ms | Direct total, ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 8 / 0 | 3 | 3,594–3,595 | 9.582 | 9.190 |
| 16 | 16 / 8 | 4 | 7,698–7,702 | 19.327 | 19.387 |
| 16 | 16 / 15 | 4 | 7,699–7,702 | 19.429 | 19.270 |
| 64 | 32 / 0 | 5 | 15,911–15,912 | 39.114 | 38.895 |
| 64 | 64 / 32 | 6 | 32,327–32,329 | 79.517 | 80.589 |
| 64 | 64 / 63 | 6 | 32,327–32,329 | 80.153 | 80.207 |
| 256 | 128 / 0 | 7 | 65,159–65,170 | 160.920 | 160.008 |
| 256 | 256 / 128 | 8 | 130,834–130,858 | 325.275 | 324.890 |
| 256 | 256 / 255 | 8 | 130,835–130,857 | 328.670 | 329.424 |

The index reduces integer-pair reconstruction time in these cells, but that stage is small compared with group powering. For the current last position at capacity 256, those stages take 0.348 ms indexed versus 0.668 ms direct, while complete opening generation takes about 329 ms either way. Total-time differences are small and mixed. The experiment establishes no reliable point-query speed advantage.

The median combined root/index arithmetic append cost is 2.322 ms, 2.291 ms, and 2.311 ms at capacities 16, 64, and 256. These are medians of per-process append means; worst-case latency is not measured. Index work is included, even though it is small at these capacities. Prime generation, record hashing, authenticated-universe provisioning, and a complete publication protocol are absent.

Retained integer-index payload spans 41,038–41,050 bits, 229,842–229,888 bits, and 1,182,108–1,182,340 bits, respectively. Each process separately retains its input pairs and N+1 roots; the latter's fixed group encoding occupies 768(N+1) bytes. The point opening itself occupies 768 group-encoding bytes, excluding metadata and any parameter authentication. Point-equation checks take roughly 2.3 ms and do not include untrusted decoding or setup validation.

A full-prefix query at capacity 256 visits just **one** cached node yet returns about 131,000 integer witness bits. This is a concrete example of why node count cannot replace exponent or communication accounting. The entire process's peak RSS ranges from 2.063–2.109 MiB, 2.422–2.484 MiB, and 3.313–3.344 MiB at the three capacities. Those physical measurements include both methods and validation and do not isolate either method's working memory.

This route gives a more concrete conditional prefix interface than the assumed morphic bit extractor. Its ordinary historical prover and integer cache still have unfavorable costs. A compatible succinct shared-exponent argument, correctly authenticated universes, and a better historical proving algorithm would all be required before claiming the requested result.

The [joint-witness follow-up](JOINT_PREFIX_RESEARCH.md) subsequently specializes homomorphism-preimage arithmetic to both prefix equations with one representation commitment. It states a conditional coordinatewise extraction argument and implements direct and two-pass quotient generation. The transcript arithmetic is now checked, but concrete setup/composition security and fast historical proving remain unresolved. KVaC Section 2.1 also independently confirms prior art for the two-component root, insertion and opening-update equations used here.
