# Structured proof maintenance and the online-history boundary

Research date: 2026-09-10. Cauchyproofs supplies a relevant mathematical algorithm, and a standalone Rust adapter now exercises its historical scheduling. **This is prior art and does not establish the requested SOTA transparency log.** The useful question is whether its shared computation can replace the forest's historical witness arrays while retaining fast arbitrary individual queries.

## Primary-source scope

[Cauchyproofs](https://www.cs.purdue.edu/homes/luo401/paper/Cauchyproofs__Batch_Updatable_Vector_Commitment_with_Easy_Aggregation_and_Application_to_Stateless_Blockchains.pdf), by Luo, Jia, Ospina Gracia, and Kate, uses Cauchy-matrix algorithms for KZG proof maintenance. Theorem 5.1 gives O((a+b) log^2(a+b)) work for a requested proof positions and b updates. Section 6 gives O(N log N) all-proof computation. Sections 2.5 and 7 process a supplied update/query stream by divide and conquer; Theorem 7.1 includes a third logarithmic factor. This is a total stream-processing bound, not a stated individual online-query bound. The relevant construction, matrix identities, history proof, and evaluation sections were inspected; no new security reduction or full implementation audit is claimed.

The authors' [Rust source](https://github.com/zhtluo/buvc-rs/tree/a1d73baaccc3c8cdc9898317bde29fd421ed61ca) provides the batch-update and all-proof kernels. The inspected revision exposes no history scheduler. The standalone adapter below supplies that scheduler, starting forward from the known zero vector rather than reversing from known current proofs.

The [Newton-interpolation alternative already reviewed](COEFFICIENT_RESEARCH.md) does not remove this issue: its stated all-proof append bound is linear for a single addition. No new Newton backend was added.

## The adapter's exact statement

Write a KZG proof at position i as a linear function of the vector values. For fixed authenticated parameters, let W(i,j) be the public group-valued contribution of a unit change at position j. Beginning with the zero vector, a query after event time t has the honest proof

```text
P(i,t) = sum over update events e<t of delta_e * W(i, position_e).
```

This equation concerns honest proof computation. Binding still depends on the underlying KZG assumptions and correctly generated parameters. It is not an extraction theorem for arbitrary group elements.

The [Rust scheduler](../benchmarks/cauchy-history/src/lib.rs) splits an event slice into left and right halves. It computes the contribution of all left updates to all right queries with the upstream batch kernel, then recurses on both halves. Repeated update positions are combined by adding their deltas. Repeated right-query positions share one newly computed contribution, which is added to each separate query output. Thus repeated positions and repeated versions are not silently discarded. Subproblems lacking either updates or queries are skipped.

**Correctness of the routing.** Fix an update event e and a query event f. If e precedes f, exactly one recursion node separates them into its left and right children: their lowest common ancestor in the recursion tree. That node contributes delta_e W(i_f, position_e). At higher nodes both events lie in one child; below that node they lie in separate subproblems. The pair is therefore included exactly once. If e follows f, the unique separating node has the opposite orientation and contributes nothing. Linearity justifies combining equal update positions and distributing equal contributions among query outputs. Summing these pairwise contributions gives precisely P(i_f,f).

The implementation assigns an output ID to every query event. Let Q count these events, even when many concern the same position, and let T count updates. Output size alone is Omega(Q). The batch bound must not use only the number of distinct queried positions when many historical versions are requested.

## Full cost of this schedule

Set R=T+Q. At one recursion depth, event slices are disjoint and contain R events in total. Each cross-step has no more unique update/query positions than the events in that slice. Given a batch kernel costing O(k log^2 k), the work at that depth is at most O(R log^2 R). There are O(log R) depths, giving

```text
total offline scheduling and arithmetic: O(R log^3 R).
```

Ordered-map aggregation, input validation, sorting, and output additions fit inside this upper bound. The scheduler borrows event slices and releases each cross-step's temporary objects before recursion. Its own retained event/output state is O(R); the upstream polynomial routines and public parameter/context tables must be counted separately. The implementation retains no reusable table that answers future unseen historical queries in this bound.

With one old query, R still contains the update history being processed. The formula does not become O(log^3 T). The direct replay alternative applies the updates preceding that query and can use fewer operations than the general batch kernel. Processing a known collection together is useful, but requesting an arbitrary proof later is a different access requirement. The user's objective includes the latter without a favorable query-frequency assumption.

The [existing full-history forest](FOREST_RESEARCH.md) pays for retained witness rows so that proof generation can copy a few points. Replacing them with this event journal changes query work; it cannot preserve the forest's O(h) generation claim without another construction.

## A concrete snapshot tradeoff

Consider the straightforward alternative of storing all N current point proofs after every K updates. Keep the intervening update journal and reconstruct an individual historical proof by replaying at most K-1 changes from the preceding snapshot. The checkpoint commitment and parameter tables remain separate state.

For T updates, this representation uses O(N(1+T/K)) cached proof points and O(K) worst-case proof-update operations per query. Rebuilding a row in O(N log N) gives O(N log N/K) amortized rebuild work per append, in addition to the commitment update; a synchronous rebuild still has O(N log N) worst-case cost. These are bounds for this explicit snapshot algorithm, not lower bounds on every compressed representation.

At full occupancy T=N, retaining only already occupied positions does not remove the quadratic numerator. If K divides N, the sampled row lengths sum to

```text
K + 2K + ... + (N/K)K = N^2/(2K) + N/2.
```

Consequently K=polylog(N) leaves superlinear cached proof state in this family. Choosing K=Theta(N) makes that state linear but permits linear replay work for an arbitrary historical query. Shared setup and record storage are additional. This explains why adding occasional all-proof transforms to a journal is insufficient for the desired combined result; it does not rule out a different algebraic representation.

## Implementation evidence

The [standalone harness](../benchmarks/cauchy-history/README.md) pins the authors' library and keeps the ATS core and existing proof formats unchanged. Its conformance test checks 99 historical queries against independent inverse-FFT interpolation and synthetic polynomial division. The fixtures include repeated positions, cancellation, zero deltas, an empty history, and multiple queries at one version. Both replay and batched outputs agree with every independent proof, and the historical pairing equations accept.

The measured runner uses arbitrary field-valued append fixtures, spans old and current checkpoints, and explicitly includes a single halfway-history query. All setup seeds are public and unsuitable for deployment. In-memory pairing acceptance does not audit untrusted wire decoding or establish checkpoint authentication. This is a proof-generation screen: there is no prefix-consistency protocol or online historical service in the adapter.

The [complete measurement artifact](../benchmarks/cauchy-history-2026-09-10.json) retains all 18 successful processes, 54 paired samples, exact commands, work counters, resource reports, and 11 source/build fingerprints. The measured outputs contain 1,755 equal historical proof pairs and 1,755 accepted pairing equations, in addition to the independent 99-query test. Every process also checks its final root against a full-vector rebuild. Release tests, Rust 1.85 checking, and Clippy with warnings denied passed.

Each cell below uses three processes with public seeds 1000, 1001, and 1002. Each process measures three pairs and alternates which method runs first. Cell order reverses in the middle repetition. A reported time is the median of the three process medians; each time covers the **entire supplied query collection**, not one query. The machine was an Apple M4 Pro with 48 GiB RAM, macOS 26.6.2, Rust 1.98.1, and one Rayon thread. The separate pilot is excluded.

| Updates / capacity N | Query events Q | Batch total, ms | Replay total, ms | Batch / replay | Whole-process peak RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 1 | 153.950 | 3.593 | 42.85 | 3.047–3.125 |
| 64 | 64 | 1,872.751 | 234.142 | 8.00 | 3.812–3.859 |
| 256 | 1 | 1,039.747 | 14.419 | 72.11 | 3.922–3.953 |
| 256 | 64 | 11,437.065 | 926.062 | 12.35 | 5.141–5.250 |
| 1,024 | 1 | 6,147.108 | 56.624 | 108.56 | 7.750–7.875 |
| 1,024 | 64 | 65,460.940 | 3,620.328 | 18.08 | 9.250–9.594 |

The batched route is slower in **every measured pair**. Its asymptotic total-stream upper bound does not imply an advantage for these input sizes and query counts. Host load was not controlled: all observations remain in the artifact, including one 104.864-second batch sample in the largest cell. The table is descriptive, with no confidence interval or extrapolation to larger capacities. This experiment uses a historical event schedule, whereas the paper's bulk-update measurements address a different workload; it is not a reproduction or contradiction of that evaluation.

**Storage accounting.** Retained public parameters and derived context together serialize to 304N+104 bytes: 19,560, 77,928, and 311,400 bytes at the three capacities. The runner additionally retains N historical root fixtures and N unused full-rebuild proof points, each representing 48N compressed bytes; neither query method reads the latter proof vector. Each query-result vector represents 48Q bytes, and input deltas represent 32N bytes. These serialized payloads exclude projective-coordinate expansion, metadata, allocator capacity, event/query indices, simultaneous copies, and polynomial temporaries. The RSS range measures the whole process, including setup, both methods, fixtures, and validation; it cannot isolate either algorithm's peak memory. Record storage and an online historical archive remain absent.

## Consequence for the next construction

Cauchy structure permits fast transforms despite full-rank submatrices; the earlier [fixed-rank obstruction](SPACE_TIME_RESEARCH.md#why-two-tempting-shortcuts-are-insufficient) must not be read as excluding such algorithms. This implementation makes one such route concrete. Its batch computation and historical event processing still leave the online time/space requirement unresolved.

A qualifying replacement must either retain a shared representation with a better individual-query bound or change the proof primitive and supply the corresponding inclusion/consistency reduction. Another all-proof batch speedup alone does not establish that result.

## Mathematical follow-up: polynomial preprocessing

[Kedlaya and Umans, Section 5 and Theorem 5.1](https://users.cms.caltech.edu/~umans/papers/KU08-final.pdf), give a more relevant individual-query result for known polynomial coefficients over finite rings. For degree D and field size q, their preprocessing and storage are D^(1+delta) log^(1+o(1)) q for any fixed delta>0 and sufficiently large D; an individual evaluation then takes poly(log D) log^(1+o(1)) q time. The construction uses integer lifts, reductions modulo smaller primes, and CRT reconstruction. Section 7.2 also explicitly distinguishes its general-characteristic algorithm from a linear straight-line program in the input coefficients. Those sections were inspected, rather than assuming that the scalar algorithm transfers to group coefficients.

Here is the transfer issue in elementary algebraic terms. The Cauchy kernel needs a sum of **group-valued** terms, not merely an evaluation of known scalar coefficients. Let G be a nontrivial group of prime order p and r a distinct prime. There is no nontrivial additive homomorphism from G to the additive group of a characteristic-r field: for any image x, p*x=0, but p is invertible in that field, so x=0. Nor can G retain its group addition as a vector space of characteristic r, since that would require r*P=0 for every P in G. Thus changing coefficient moduli is not an operation supplied by the ordinary prime-order group interface. Reducing encoded point coordinates does not establish the required homomorphism.

This is a narrowly scoped obstruction to a direct module-level substitution. It is not a lower bound against every algorithm manipulating point encodings, a new commitment primitive, or preprocessing known scalar data. The structured group FFT used by Cauchyproofs stays in the original scalar field and has no such modulus change.

The algebraic result of [Bhargava, Ghosh, Kumar, and Mohapatra, Theorem 8.1](https://arxiv.org/pdf/2111.07572), gives D^(1+o(1)) storage and D^o(1) query cost over fields F_(p^a), for fixed p and a=poly(log D). Section 8's construction and theorem were inspected. This small-characteristic regime cannot simply be assigned to the current BLS12-381 scalar field while preserving the joint security-parameter analysis. Also, D^o(1) is not itself a logarithmic query bound.

There is a separate cryptographic compiler to consider. The indexed [polynomial-preprocessing paper, Section 1.2, page 6](https://eprint.iacr.org/2025/238.pdf), by Campanelli et al., commits to a preprocessing table with a VC and opens the cells needed for evaluation. The accessed text distinguishes evaluation binding from strong evaluation binding and explains that arbitrary tables need not encode one bounded-degree polynomial. Stronger variants require additional machinery. Only indexed sections were available in this review; the full construction and reductions were not audited.

For ATS, certifying the table's relation to the intended polynomial would be a real protocol obligation. A short collection of authenticated table lookups must not silently replace that obligation. Append maintenance, arbitrary historical tables, prefix consistency, and the total cost of authenticating each probed cell would still need to be derived. These results motivate further mathematical study, but none currently supplies a justified replacement for the historical cache.

## Linear-time all-proof preprocessing and changing challenges

[FlexProofs](https://arxiv.org/pdf/2601.03031), by Jing Liu and Liang Feng Zhang, is another relevant static alternative. Sections 3–4 and the evaluation were inspected. Section 4.3 states O(N) all-proof computation, O(log N+b) proof size, and O(b log N) verification, with O(N/b+sqrt(N) log N) cryptographic operations. Its layers combine a functional commitment over group elements with multilinear polynomial commitments. Section 4.2 distinguishes all-proof preprocessing from subsequent individual opening. The faster functional verifier adds an n-SDH assumption; the construction also uses trusted setup and Fiat–Shamir. Its reported experiment uses C++/mcl and approximately 100-bit-security BN_SNARK1; no code from that experiment was run or ported here. The full reduction was not audited.

These stated verification bounds provide no asymptotic improvement over logarithmic hash verification for any allowed b>=1. The implementation's target remains a general historical log, so faster static preprocessing alone would not justify adopting this primitive. HydraProofs' [institutional abstract](https://researchportal.hkust.edu.hk/en/publications/hydraproofs-optimally-computing-all-proofs-in-a-vector-commitment/) likewise describes linear all-proof generation and compatibility with multilinear SNARKs; its full construction was not available in this follow-up, and no independent benchmark is claimed.

**Shared computation and materialized output are different costs.** Independently of the primitive, suppose N detached proof messages each contain L words. Writing all messages separately takes at least NL word writes. An O(N)-work shared representation can coexist with longer individual messages: common components need only be constructed once, then copied or referenced when a query arrives. Consequently, a linear all-proof arithmetic claim must not be converted into constant-cost detached output. Conversely, multiplying every proof's length by N is not a valid lower bound on a shared server representation. The experimental forest and belt already illustrate why this distinction matters.

**An incremental folding identity.** Let f_0,...,f_(m-1) be vectors over a field, and retain their weighted sum g=sum_j r_j f_j. Suppose one append changes only f_k to f_k+delta, but the next proof transcript supplies weights r'_j. Exact arithmetic gives

```text
g' - g = sum_j (r'_j-r_j) f_j + r'_k delta.
```

To prove the identity, substitute the changed vector in g'=sum_j r'_j f'_j, separate the k-th delta term, and subtract g. If the weights remain identical, this reduces to one local delta update. If weights change, the first sum remains, including terms from unchanged vectors. A new construction may maintain additional sufficient statistics or use another representation, but simply reusing the local update formula omits these terms.

This identity does not prove a lower bound on evaluating the first sum, and it does not assert that either published scheme has an incorrect update algorithm. It specifies an obligation for a proposed incremental extension. Keeping public challenge weights fixed across adaptively chosen future appends would also need a security argument for that exact transcript model. A static folding proof does not supply that argument merely because its commitment operation is homomorphic.

The later [partial-fraction study](RATIONAL_FUNCTION_RESEARCH.md) checks a different cryptographic presentation of the same arithmetic. It derives a corrected prefix-and-padding pole criterion, its quotient-ring equivalence to the polynomial projector, and a public-product formula that returns to this Cauchy kernel. The result does not transfer the newer paper's single-key binding reduction to prefix consistency or remove the linear historical MSM.
