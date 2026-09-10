# Binary masks, extractable subset products, and historical log costs

Research date: 2026-09-10. This study investigates a different algebraic interface for the general log. It gives a conditional reduction and implements one exact arithmetic component in Rust. **It does not implement a morphic accumulator, establish the required extractor, or demonstrate a SOTA log.**

## Source scope

The [CRYPTO 2026 publisher abstract and notes](https://link.springer.com/chapter/10.1007/978-3-032-35424-2_16) motivated this investigation. The full paper remains unavailable through the accessed sources. The author's [16-slide conference presentation](https://iacr.org/submit/files/slides/2026/crypto/crypto2026/535/535_slides.pptx) was downloaded; its text and embedded construction images were inspected. Slides 5–10 encode binary powers as canonical group representatives and distinguish integer subset products from products modulo the value-group modulus. Slide 8 combines subset proofs, a modular-exponent relation, and exponent knowledge. Slide 9 introduces GEDI. Slide 7 includes logarithmic field work in PCS verification. Crucially, slide 12 marks the PCS adaptations as requiring trusted setup, and slide 15 lists implementation, benchmarking, and recovering transparency as future work. These slides do not supply a complete protocol specification or reduction.

The following binary-mask interface and reduction are our own conditional analysis. They must not be attributed to the paper as an implemented log construction.

## A fixed-radix encoding

Fix capacity N and a positive record-digit width b. Map each record to a digit d_i in [0,2^b), using an explicitly domain-separated record hash when records are arbitrary byte strings. Set

```text
E_n = sum_(0 <= i < n) d_i 2^(bi),    0 <= n <= N,
C_n = g^E_n.
```

The checkpoint authenticates n, C_n, the encoding rule, and the parameter identity. The oldest record occupies the least significant block. Its bits have weights 2^j for 0<=j<bN. Define B_i=g^(2^(bi)). Honest root arithmetic is

```text
C_(n+1) = C_n B_n^d_n,
B_(n+1) = B_n^(2^b).
```

For fixed b and group parameters, this takes O(b) group multiplications per append, including b squarings to refresh the basis. Unlike the earlier rational-coefficient route, this hypothetical representation needs no digit gaps growing with log N: the required extractor returns actual bits. This advantage is conditional on that stronger interface. It is not justified by replacing rational witnesses with bits in an existing proof.

Root arithmetic does not include generating the root's extent certificate or historical query proofs. Those costs remain below. Growing N, changing the encoding, and refreshing parameters also need their own authenticated transition; this note analyzes fixed capacity.

## The exact missing primitive

For an authenticated mask T contained in {0,...,bN-1}, suppose a proof for a group element Z has an efficient extractor returning bits epsilon_j such that

```text
Z = g^Y,   Y = sum_(j in T) epsilon_j 2^j,   epsilon_j in {0,1}.
```

The extractor must work jointly on the accepted statements selected adaptively in the log security game, with the same g, parameters, and mask interpretation. It must return the actual bit selection, not only a modular residue, an arbitrary integer representative, or the assertion that some selection exists. A mask identifies positions, and each position may be selected at most once. Its outputs must have polynomial bit length and its failure probability must be bounded. This is an assumed interface in this note, not an established consequence of the accessed slides.

Three mask families suffice:

| Mask | Allowed bit positions | Use |
| --- | --- | --- |
| U_n | 0<=j<bn | Checkpoint extent |
| K_i | 0<=j<bN, excluding bi<=j<b(i+1) | Inclusion at position i |
| S_m | bm<=j<bN | Prefix consistency from size m |

These masks need only O(N) distinct public descriptions. The inclusion and consistency masks use the **full capacity**, while separately certified endpoint extents enforce the actual lengths. Thus a separate public mask for every pair (m,n) is unnecessary for this interface. This statement concerns mask descriptions; it does not supply constant-cost authentication of their accumulator digests.

## Conditional security reduction

Assume the mask extractor above and the following strong-root game for the actual distribution of g: producing X and e>1 with X^e=g is computationally infeasible. The game must permit the polynomial-size exponents arising here. To reduce to an ordinary strong-root challenge, all auxiliary public parameters and the extraction experiment must also be efficiently simulatable from that challenge with the correct joint distribution. This setup-composition condition is part of the assumed interface. If two extracted integer openings for the same group element disagree, then

```text
g^a = g^c, a != c
  implies g^k = 1 for k = abs(a-c) > 0,
  hence X=g, e=k+1 satisfies X^e=g.
```

Accordingly, except for extraction or strong-root failure, every equality used below holds over the extracted integers, rather than merely modulo the group order. This is the same elementary reduction used in the [rational-opening analysis](COEFFICIENT_WINDOWS.md#one-useful-same-root-binding-calculation), specialized to integer bits.

**Extent.** An accepted U_n proof extracts E in [0,2^(bn)). Its binary representation determines n canonical digits, including leading zero digits. Two distinct extracted encodings for the same checkpoint would yield the strong-root solution above. Record-level binding additionally requires the selected record hash's collision resistance.

**Inclusion.** Require i<n and a claimed digit d in [0,2^b). Verify the checkpoint extent and a K_i proof for Z=C_n/B_i^d. Extract E from the extent proof and Y from the mask proof. The group equation gives

```text
g^E = g^(d 2^(bi) + Y).
```

A disagreement between E and d 2^(bi)+Y yields a strong-root solution. Otherwise the two integers agree. The bits of Y in the i-th block are zero, so adding the b-bit digit d in that block creates no carry from the lower blocks or overlap with the upper blocks. The i-th digit of E is exactly d. The extent certificate also forces any selected higher bits beyond bn to be absent in this exact equality.

**Consistency.** Require 0<=m<=n<=N. Verify U_m and U_n proofs for the endpoints, and an S_m proof for Z=C_n/C_m. Extract E_m, E_n, and Y. Unless strong-root security fails,

```text
E_n - E_m = Y,    Y = 0 mod 2^(bm).
```

Their lowest bm bits therefore agree, establishing the whole old record prefix. Honest preserved prefixes admit such a nonnegative Y: it is precisely the encoding of the appended suffix. These arguments handle arbitrary historical endpoints and positions, with no assumption on query frequency.

All extracted mask sums are below 2^(bN). A consistency disagreement therefore yields an order multiple of magnitude below 2^(bN+1), so the resulting root exponent needs at most bN+2 bits. For a polynomially bounded capacity and an efficient joint extractor, the reduction has polynomial-size outputs. Conditional on correctly authenticated parameters, a bad accepted log statement must fall into an extraction failure, a strong-root solution, or a record-hash collision; the probabilities add by a union bound at the corresponding reduction runtimes. This does not quantify those probabilities for an unimplemented backend. Checkpoint authenticity, freshness, and communication to detect separate views still require the [surrounding protocol](SECURITY.md).

The reduction is conditional, not unconditional binding of a finite group to arbitrarily long logs. Existence of a bounded subset representation alone is particularly insufficient once the encoding range exceeds the group order. The proof uses efficient extraction of the specific witnesses that produce an order multiple. No morphic-accumulator extractor, transcript composition, or concrete parameter selection has been established by this study.

## Parameter placement and the historical prover

A short mask description is not its authenticated group digest. If a verifier stores every precomputed mask digest, it retains O(N) group elements. The positional bases B_i also need authentication: directly deriving g^(2^(bi)) in an unknown-order group takes bi squarings, not O(log i) exponentiation work. Retaining the N bases allows direct access. Authenticating these tables through an ordinary Merkle root instead adds logarithmic hash paths to queries. A further algebraic proof for those table entries would need a separate construction and charged setup/prover/verifier costs. A constant-size subset argument alone cannot erase this choice.

For a direct public-table construction, group representatives s_j=g^(2^j) are computed by repeated squaring. Accumulating each record block's b representatives, then scanning forward and backward, constructs prefix and suffix mask digests without storing a table for every interval. Excluded-block digests can be derived by a product tree: propagate each node's outside accumulator to a child by exponentiating with its sibling's integer product. Across each tree depth the total exponent length is O(bN kappa), for kappa-bit representatives, giving O(bN kappa log N) binary-exponentiation multiplications for this setup method. Explicit products across all levels occupy O(bN kappa log N) bits during setup. Retained representatives and mask digests are separate linear tables. This is a construction cost for the stated method, not a lower bound or a claim about the paper's setup.

The [parameter follow-up](PARAMETER_AUTHENTICATION_RESEARCH.md) implements a recomputation schedule using O(bN kappa) explicit product workspace while preserving those group operations. It charges repeated integer multiplication separately. It also explains how a vector commitment can authenticate table lookups with small verifier state, provided correctness of the committed table and the additional setup assumptions are established. These are separate improvements to the parameter accounting; neither supplies the missing mask extractor.

The direct historical prover still selects up to bn bits from the committed history. A streaming product algorithm can avoid retaining their entire product, but it must process the selected factors for the new query and challenge. Caching a fresh response for every position/version can introduce quadratic state; a shared compressed representation requires its own algorithm. None of the root, mask-count, or extraction arguments above supplies that missing representation.

## Exact streamed quotient arithmetic

Let u be a residue modulo A>1, let ell>1, and let nonnegative factors s_1,...,s_t have product P_t. We need the arithmetic response

```text
W_t = u^floor(P_t/ell) mod A,    r_t = P_t mod ell.
```

Write P_t=ell q_t+r_t. For the next factor s,

```text
q_(t+1) = q_t s + floor(r_t s/ell),
r_(t+1) = r_t s mod ell,
W_(t+1) = W_t^s u^floor(r_t s/ell) mod A.
```

Initialize W_0=1 and r_0=1 because the empty product is one. The displayed Euclidean division proves the recurrence by induction. It also proves W_t^ell u^r_t = u^P_t modulo A. Primality of ell and invertibility of u are unnecessary for this arithmetic identity; a cryptographic protocol has additional requirements.

If factors have at most kappa bits, ell at most tau bits, and A at most sigma bits, the retained response has at most sigma+tau bits. The product r_t s has at most tau+kappa bits, and its quotient by ell is smaller than s. Each step uses two modular exponentiations with at most kappa-bit exponents. Thus streaming bounds arithmetic state independently of t while retaining O(t kappa) binary-exponentiation work. Input retention and modular-exponentiation workspace are additional. The full-product reference can instead contain Theta(t kappa) integer bits. This distinction concerns memory, not a sublinear-time historical proof algorithm.

The [Rust example](../benchmarks/integer-append/examples/streamed_quotient.rs) implements both routes. One exhaustive test checks 9,372 small instances, including empty products, zero/one factors, composite challenges, and nonunit bases, against independent product construction and division. The paired runner uses canonical binary powers modulo a deterministic 3,072-bit odd fixture, with seeded bit selections, and another odd fixture for response arithmetic. Its fixed challenge and uncertified moduli are unsuitable as a proof-system setup. It checks equal quotient responses and the full modular equation outside timing.

The [recorded experiment](../benchmarks/streamed-quotient-2026-09-10.json) retains all nine successful processes, 27 paired samples, exact commands, resource reports, five source/build fingerprints, and the slide-deck fingerprint. Each pair produced an identical response and passed the independently accumulated modular equation. Release tests, Rust 1.85 checking, Clippy with warnings denied, and formatting passed. The code exposes no range, accumulator, or log verifier.

Each cell uses three processes with public seeds 1200, 1201, and 1202. Three pairs within a process alternate method order, and cell order reverses in the middle repetition. Times below are medians of the three process medians. The platform was an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2, and Rust 1.98.1, with no added compiler target flags. The excluded pilot overlapped compilation; the recorded runs did not. Host load was otherwise uncontrolled, all observations were retained, and no confidence interval is asserted.

| Bit positions | Selected factors | Streamed total, ms | Materialized total, ms | Streamed / materialized | Full product, bytes | Whole-process peak RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 31–33 | 420.720 | 209.228 | 2.011 | 9,709–10,494 | 2.156–2.203 |
| 256 | 132–137 | 1,993.213 | 1,000.344 | 1.993 | 48,850–50,024 | 2.781–2.938 |
| 1,024 | 509–526 | 7,965.105 | 4,147.079 | 1.921 | 192,361–200,058 | 4.031–4.250 |

Bit positions are not record counts. These are total response times for the selected factor sets, not per-record or per-factor latencies. Seeded inputs differ across processes, including their selection counts, so the summary does not isolate timing noise on one fixed input. Both routes use the same input within each pair.

The streamed route was slower in every measured pair. The two methods also differ in modular-exponentiation scheduling; this experiment does not compare every possible simultaneous-exponentiation optimization. It establishes arithmetic agreement and records this implementation's cost, without predicting full morphic-accumulator performance.

The streamed witness and remainder together need at most 3,327 integer bits here, as does the remainder-times-factor temporary separately. Those bounds are not additive descriptions of the entire heap. Both modes retain the input factor vector, and modular exponentiation, integer headers, allocator capacity, the materialized quotient, and validation add memory. RSS measures all of these in one process and does not independently demonstrate either method's peak-memory advantage. A generator-fed implementation could omit the input vector but would have to account for generating or reading its factors.

The result preserves a potentially useful memory technique while leaving the general-log bottleneck intact: a newly requested historical statement still entails selected-factor processing in this direct approach. Neither the conditional mask reduction nor these measurements establishes the requested time/space and practical improvement.

The [dual-number history study](DUAL_NUMBER_HISTORY_RESEARCH.md) investigates a separate prior-art commitment family whose prefix relation needs shared integer-exponent knowledge instead of the assumed bit-selection extractor. It also gives a scoped CDH reduction for a general merger that receives only short product/quotient summaries. That reduction does not establish a lower bound for the restricted morphic subset family; it identifies why ordinary integer associativity alone cannot justify such a merger.
