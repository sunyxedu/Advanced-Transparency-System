# Time and Space: A Stricter Assessment

The target remains a general transparency log with arbitrary records, positions, historical checkpoints, and prefix intervals. An improvement restricted to rare queries, recent records, or a favorable key distribution is insufficient. The Rust candidate is still experimental and does not meet the target of a theoretical and practical improvement over current SOTA.

This note derives a linear-cache variant of the earlier construction. It removes one asymptotic storage problem in that candidate; it does not establish a new cryptographic primitive or superiority over existing logs.

## What a comparison can improve

For n arbitrary b-bit records that a server must recover exactly, worst-case record storage is at least nb bits. There are 2^(nb) possible histories, and a lossless representation must distinguish them. Randomized encoding cannot remove the worst-case bound while guaranteeing exact recovery. This elementary counting argument does not lower-bound authentication metadata separately, nor does it cover a server allowed to discard records or outsource their storage.

An append must consume the new record. At fixed record size, an O(1) append is already asymptotically optimal in an ordinary sequential machine model. Merkle Mountain Belt reports constant-time append including commitment maintenance, with logarithmic worst-case membership paths.[^belt] Thus, a literal demand to strictly improve every time and total-space asymptotic over all current constructions is unattainable. There can still be meaningful advances in query/proof costs, authentication overhead, constants, and combinations of bounds. These axes must remain visible rather than being combined into a favorable headline.

The useful unresolved question here is whether smaller proofs and faster general queries can coexist with economical publication, linear total storage, and favorable concrete performance. The current candidate has not shown that combination. Comparisons with key-transparency dictionaries must additionally preserve complete-key-history and auditing semantics.

## A general cache accounting lemma

Let B_l be the branching factor at level l, C_l the number of records in a full level-l subtree, and C_-1=1. Then C_l=B_l C_(l-1). Levels are numbered from the leaves. The implementation retains historical rows when an immediate child completes; an active child is represented by one correction to a retained row.

A node with t completed children stores:

```text
(t+1) commitments
(t+1) B_l ordinary witnesses
(t+1)(t+2)/2 suffix witnesses.
```

Since t<=B_l, this is O((t+1)B_l) group elements. Across level l, at most floor(n/C_(l-1)) immediate children have completed. There are at most floor(n/C_l)+1 allocated nodes. Consequently the cache at that level is

```text
O(n B_l / C_(l-1) + B_l).
```

The same ratio B_l/C_(l-1) controls amortized witness-refresh work per appended record. Each completion costs O(B_l) group operations and occurs once per C_(l-1) records. Active-path commitment maintenance separately costs O(h) per append for h levels; the accounting does not eliminate that work.

Summing over levels gives the more informative bound

```text
cache = O(n sum_l B_l/C_(l-1) + sum_l B_l)
refresh work per append = O(sum_l B_l/C_(l-1)) amortized
shared quotient parameters = O(sum_l B_l^2).
```

The original schedule took B_l=C_(l-1) above the leaves, making every ratio one. This explains its O(nh) historical cache: it is a scheduling cost, not an unavoidable consequence of retaining arbitrary historical endpoints.

## A linear-cache schedule

Use powers of two and define

```text
C_0 = B_0 = 2
e_l = log2 C_l
B_l = 2^max(1, floor(e_(l-1)/2)),  l>=1
C_l = C_(l-1) B_l.
```

The first branching factors are `2, 2, 2, 2, 4, 8, 16, 64`; the corresponding capacities are `2, 4, 8, 16, 64, 512, 8192, 524288`.

**Depth.** After the constant-size initial levels, e_l=e_(l-1)+floor(e_(l-1)/2). For e_(l-1)>=2 this lies between (4/3)e_(l-1) and (3/2)e_(l-1). Hence reaching log2 N requires h=Theta(log log N) levels.

**Summable refresh ratios.** Above the initial levels,

```text
B_l/C_(l-1) = 2^-ceil(e_(l-1)/2).
```

The exponents e_(l-1) are distinct increasing integers. Their sum is bounded by the convergent series over all positive integer exponents. Adding the constant leaf contribution leaves sum_l B_l/C_(l-1)=O(1).

**Initialization and parameters.** The branching factors increase at least geometrically after the initial repetitions, so their sum is O(B_top) and the sum of their squares is O(B_top^2). Since B_top<=sqrt(C_previous), B_top^3<=N. Thus sum_l B_l=O(N^(1/3)) and sum_l B_l^2=O(N^(2/3)). These bounds concern capacities in this schedule; they are not a capacity-expansion protocol.

The resulting operation bounds are:

| Resource or operation | Linear-cache schedule |
|---|---|
| Parameter derivation and storage | O(N^(2/3)) group/field operations and group elements |
| Initial allocation | O(N^(1/3)) |
| Historical cache, excluding shared parameters and records | O(n+N^(1/3)) group elements |
| Append including maintained root | O(log log N) amortized; O(N^(1/3)+log log N) worst case |
| Historical checkpoint or arbitrary proof generation | O(log log N) cryptographic operations |
| Inclusion/prefix proof payload and verification | O(log log N) group elements / cryptographic operations |
| Verifier state | O(log log N) group elements |

At n=N the full server state, including records and public parameters, is O(n). For overprovisioned n<N the explicit bound is O(n+N^(2/3)), so it would be incorrect to claim unconditional O(n) storage. The same record-size and security-parameter qualifications as the original analysis apply.

This is a cost derivation for the existing algebraic algorithms under another schedule. Their conditional soundness argument is unchanged: strengthened batch-opening binding, evaluation binding, authenticated correctly generated parameters, and collision-resistant encodings remain necessary. A finite implementation and tests do not establish those assumptions or a complete reduction.

## Implementation and comparison

`GeneralParameters::insecure_test_setup_with_widths` accepts explicit leaf-to-root widths and validates all widths and the total capacity before generating parameters. It supports powers of two from 2 through 256 as a laboratory limit; the unbounded asymptotic family is not fully implemented. Tests cover unequal widths, independent root calculations, every small historical inclusion position and prefix interval, and malformed schedules.

The equal-capacity experiment uses N=8192 and n=4096:

- Shallow schedule: `2, 2, 4, 16, 32`, height 5.
- Linear-cache schedule: `2, 2, 2, 2, 4, 8, 16`, height 7.

It performs three rounds in one process, alternates schedule order, publishes a root after every append, and measures arbitrary current/historical inclusion and prefix queries. Setup, cache points, parameter points, proof bytes, and timing are reported separately. The same-process hash baseline remains essential: improving the earlier candidate would not establish a practical SOTA improvement.

```sh
cargo run --locked --release --features algebraic --example schedule_scaling
```

See [the measurement report](GENERAL_LOG_BENCHMARKS.md) for the recorded outcome and limitations.

## Why two tempting shortcuts are insufficient

**Sparse version deltas.** SonicDB S6 stores changed slots against a directly referenced base node and materializes a new base when a threshold is exceeded; it avoids long delta chains.[^sonic] That is relevant implementation prior art. Here, however, changing one committed scalar changes all ordinary KZG opening witnesses in its node. A sparse child-vector change does not imply a sparse witness-row change. Keeping the change as one scalar is possible, but evaluating many accumulated changes at an arbitrary requested position reintroduces work. S6's storage measurements are not evidence that this witness-maintenance cost disappears.

**Assumed low rank.** The public off-diagonal update formula contains the weights 1/(j-i). On disjoint sets of r row and r column indices, these weights form a Cauchy matrix. Its determinant is nonzero when all indices are distinct in the field. Therefore it cannot have an exact fixed-rank scalar factorization independent of r. This rules out one proposed shortcut—replacing all such weights by a constant number of separable scalar terms. It is not a lower bound against every structured-matrix algorithm, group representation, or commitment scheme. Fast transforms or time/space tradeoffs could still help.

The subsequent [Cauchyproofs study](CAUCHY_HISTORY_RESEARCH.md) implements one such structured-matrix route in a Rust history scheduler. It accounts for the full update/query stream and derives the storage cost of an explicit snapshot alternative. Neither the full-rank argument nor the batch upper bound settles fast individual historical queries. The same study examines why general-field polynomial preprocessing does not automatically operate on group-valued proof coefficients.

The 2026 Fractional Verkle Trees preprint combines independent subtrees with a Merkle coordinator and focuses on implementation costs and concurrency.[^fractional] Its stated limitations include concentrated partition load and an unmeasured cache miss-rate curve against mainnet access traces. Its reported gains do not supply an arbitrary-history proof-cache theorem for this candidate. Neither the preprint's broad novelty language nor its headline measurements are used as a verified baseline result here.

## Remaining barrier

The linear-cache schedule addresses the extra factor in server storage, at the price of more levels. It does not make the active path constant-time, make pairings comparable to hashing, remove setup assumptions, or provide dynamic capacity expansion. A qualifying general-log SOTA result still needs an independently defensible construction and matched theoretical and experimental comparisons. This document records progress toward that result, not completion.

The later [shared-key batching experiment](GENERAL_LOG_BENCHMARKS.md#shared-key-randomized-verification) reduces verification time within this candidate by roughly a factor of two, but leaves proof bytes, cache space, proof generation, and append work unchanged. It still loses to the hash reference by hundreds to thousands of times in the displayed verification measurements. That evidence narrows the next research priority: another constant-factor batching change is insufficient to establish the requested combined result.

For the original active-path implementation, append visits all h levels even when no child freezes. Its active-path work is therefore Theta(h), not merely an upper bound that batching might remove. Meanwhile the proportionately provisioned cache is linear, matching rather than improving the asymptotic total-space order of existing hash logs. Improving that algorithm's full cost vector requires changing the commitment/update or storage representation, not just optimizing its verifier. This statement concerns that implementation; it is not a universal lower bound on all transparency constructions.

The subsequent [completed-child forest](FOREST_RESEARCH.md) makes such a change: only carry levels update, giving O(1) amortized append under the summable schedule, and empty upper proof-cache nodes are never allocated. It retains arbitrary historical proofs through a different frontier/boundary relation. This removes the earlier active-path barrier, but not the large worst-case carries, shared-parameter storage, or the need for a favorable matched experimental comparison.

The subsequent [published-belt append experiment](GENERAL_LOG_BENCHMARKS.md#published-belt-append-comparator) measures a stronger root-maintenance baseline. It confirms a constant logical hash bound in the tested prefixes and lower append/root latency than the cached RFC tree, while retaining linear mountain-hash storage. It measures prior art and only that operation. [FRONTIER_RESEARCH.md](FRONTIER_RESEARCH.md) records the full comparison requirements and explains why neither authenticated-dictionary lower bounds nor record-storage counting alone settle the general-log research question.

### Further primitive screening

Two additional primary-source checks constrain the next step. Titan's published abstract gives transparent setup, O(n) commitment, O(sqrt(n)) evaluation, and O(n^(1/4)) proof size and verification; it replaces outer pairing commitments with group-based proximity protocols.[^titan] Those costs are for its PCS task. They do not supply a constant-time append or arbitrary historical-prefix algorithm. Substituting it directly for a node's KZG opening would lose the constant-operation node verifier on which the depth analysis depends. A different composition would need a fresh cost and security derivation.

Cini et al. construct a lattice PCS with transparent setup under Module-SIS, using Fiat–Shamir for a non-interactive form.[^lattice] Their headline proof-size comparison is with FRI and another lattice PCS. It is not a comparison with a single certificate-transparency inclusion path. Before considering it as a replacement, its message bounds, update operations, proof-maintenance work, and prefix relation would all need to be matched. At this screening stage the abstracts were verified; the full PDFs were unavailable through the attempted publisher downloads. No detailed cost or implementation claim is inferred from uninspected text.

These checks do not rule out either primitive as a research ingredient. They rule out treating a newer PCS name or a smaller proof in another task as sufficient evidence for the present objective.

The later [lattice update study](LATTICE_RESEARCH.md) reads the relevant update sections of earlier lattice VCs and inspects the Cini et al. slide construction and artifact README. It distinguishes fixed linear witnesses, fresh randomized sums, and canonical digit decompositions. The artifact is a size estimator rather than a timed PCS implementation. Exact Rust algebra checks support the distinctions; no lattice log backend or matched performance advantage is established.

The following [RoKoko implementation screen](ROKOKO_UPDATE_SCREEN.md) measures a concrete sparse update to a basic matrix commitment and two recursive layers. Its fixed arithmetic count avoids full matrix recomputation, but the retained witness, digit caches, expanded keys, and structured keys are all counted. There is no historical archive or opening verifier in this standalone harness, so its root-maintenance timings do not establish a complete log cost bound.

[^belt]: Cevallos, Hambrock, and Stewart. *Merkle Mountain Belt*, 2025. https://arxiv.org/abs/2511.13582
[^sonic]: Crisci, Schüler, Jordan, and Scholz. *SonicDB S6: A Storage-Efficient Verkle Trie for High-Throughput Blockchains*, 2026, Section 3. https://arxiv.org/html/2604.06579v1
[^fractional]: Kaur and Fraga. *Fractional Verkle Trees: A Hypertree Decomposition and Verified Proof Serialization Architecture for High-Performance Blockchain State Accumulators*, 2026. https://arxiv.org/html/2606.17111v1
[^titan]: Kamath, Prakash, Samanta, Sekar, and Singh. *Titan: Efficient Polynomial Commitments from IOPs over Groups*, 2026, abstract. https://eprint.iacr.org/2026/908
[^lattice]: Cini, Malavolta, Nguyen, and Wee. *Polynomial Commitments from Lattices: Post-Quantum Security, Fast Verification and Transparent Setup*, 2024, abstract. https://eprint.iacr.org/2024/281
