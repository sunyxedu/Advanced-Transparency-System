# Completed-child algebraic forest

Status: implemented research candidate, 2026-09-09. This changes the active-path construction's append algorithm and historical storage. It retains arbitrary historical inclusion and consistency queries. It is **not an established SOTA result**: novelty, the complete cost comparison, capacity growth, and deployment assurance remain unresolved.

The costs and exact node counts below describe the default eager implementation. The optional [deferred implementation](DEFERRED_FOREST_RESEARCH.md), added on 2026-09-10, preserves the protocol while changing when witness arithmetic is performed.

## Construction

Use the same validated polynomial parameters and level capacities as the [existing hierarchy](GENERAL_LOG_RESEARCH.md). Let C[-1]=1 and C[l]=B[l] C[l-1]. A node at level l commits to a vector of completed children only. It never commits to a changing partial child. Internal child encodings bind the level, full child capacity, and commitment; record encodings retain the global index and byte length.

For n below the configured capacity, write its mixed-radix expansion

```text
n = sum_l d[l] C[l-1],       0 <= d[l] < B[l].
```

At full capacity, the top digit may equal its width and all lower digits are zero. For each nonzero digit, keep a frontier node containing exactly d[l] complete children. In descending level order, these nodes cover disjoint consecutive intervals of the entire record prefix. No record is deferred from the checkpoint.

Hash each frontier node's canonical commitment together with its level, occupied-child count, and parameter context. Forward-fold these hashes from the highest present level to the lowest. A separate checkpoint hash binds the resulting fold, size, and context. The checkpoint has a fixed 32-byte digest; this is a new research encoding, not an RFC tree root or the earlier algebraic checkpoint type.

Append inserts one record into the leaf-level node. A full node becomes one completed child of the next level. Continue only through these carry levels, stopping at the first node that remains partial, or at the configured top. Lower frontier slots have become empty. One updated frontier hash is folded into the cached, unchanged higher prefix; the cached lower prefix slots are set to this result. Thus append does not recompute a commitment at every configured level.

The [Rust implementation](../src/algebraic/forest.rs) stores nodes by aligned interval number at each level. It creates a node when its first complete child arrives. This permits direct retrieval of a historical node and avoids allocating a large empty path at log initialization. Repeated values and arbitrary byte strings remain permitted.

## Historical witness storage

At time t within a width-B node, a historical forest query only opens positions i<t. Consequently its ordinary opening row need contain only t witnesses. Keep one full B-entry working row to process the next child update; once the node fills, move the final working row into the last historical row and discard the separate working state. The original hierarchy retains its unrestricted rows because it also opens active positions.

The forest still retains every node commitment and the prefix-quotient rows required for historical consistency. With t completed children, its exact counted G1 state is

```text
commitment history:             t+1
ordinary historical witnesses: t(t+1)/2
prefix-quotient history:        (t+1)(t+2)/2
current full working row:      B if t<B, otherwise 0
total:                         (t+1)(t+2) + B * indicator(t<B).
```

For a full node, this is (B+1)(B+2) points, versus (B+1)(3B/2+2) in the original unrestricted cache. This is a constant-factor saving, not an asymptotic improvement in B. The implementation counts frontier commitment copies separately. These point counts exclude allocator metadata, field elements, records, and shared parameters.

## Optional public update precomputation

The default mode derives each ordinary-opening update coefficient when it is needed. `PrefixParameters::precompute_opening_updates()` optionally retains these public coefficients; the corresponding `GeneralParameters` method enables the cache at every level. No imported cache, trapdoor, new assumption, or verifier change is involved. Repeated calls are idempotent. Existing parameter contexts remain identical because this is redundant local state derived from already committed parameters.

For integer-domain Lagrange basis polynomials L_j and D_i=A'(i), changing position j by v changes the opening at i by v times the commitment to

```text
U_i,j(X) = (L_j(X) - indicator(i=j)) / (X-i).

i != j: U_i,j(X) = (L_j(X) - (D_i/D_j) L_i(X)) / (j-i).
i  = j: U_i,i(X) = (L_i(X)-1) / (X-i).
```

The off-diagonal identity follows from `(X-i)L_i=A/D_i` and `(X-j)L_j=A/D_j`. Every U polynomial has degree at most B-2. Its commitment therefore uses the existing powers; precomputation exposes no additional polynomial degree. The diagonal table already exists. Computing all off-diagonal points once removes their repeated group arithmetic and field divisions from append and active-child corrections.

This cache adds exactly B^2 G1 elements per width-B parameter object. Its construction takes O(B^2) public group/field operations. Across the summable hierarchy the additional state and construction remain O(N^(2/3)); the constants and measured setup costs increase. Historical log cache counts, proof payloads, and detached verifier state do not change. No constant-factor saving is presented as a new asymptotic bound.

In the enabled mode, each append collects the updated commitment, ordinary witnesses, and prefix quotients in projective coordinates and normalizes the row together. This uses the pinned arkworks 0.5.0 [batch-normalization implementation](https://github.com/arkworks-rs/algebra/blob/v0.5.0/ec/src/models/short_weierstrass/group.rs), which shares a field inversion and handles identity points. It is a standard arithmetic optimization. Temporary row storage remains O(B); it is separate from retained parameter and log-state counts.

Tests check the cached coefficients against independent coefficient interpolation and division, and compare every retained historical row against the original mode. They cover zero values, a constant vector whose final ordinary witnesses vanish, random field values, both node representations, active-child corrections, full-node rejection, idempotence, and unchanged contexts. The exhaustive forest test also checks detached inclusion and consistency after enabling the cache under selected uniform and unequal schedules.

The [paired experiment](GENERAL_LOG_BENCHMARKS.md#optional-public-update-precomputation) measures 25–33% lower append latency, with identical historical storage and proof sizes, at the cost of additional public tables and setup. The verifier is the same algorithm in both modes, so this optimization cannot resolve its measured gap to hashing.

## Inclusion

The size and position uniquely identify which frontier interval contains the requested record. The proof gives that frontier commitment, one hash for the higher folded prefix if nonempty, and the hashes of the lower frontier entries. Their number and ordering are fixed by the size. The verifier checks this path against the checkpoint digest.

Inside the selected node, follow ordinary KZG openings through full children to the record. All requested openings are stored historical witnesses: there is no partial-child correction or scalar multiplication during honest inclusion proof generation. Generating the frontier path still hashes and serializes up to h entries. Verification still includes subgroup and pairing checks.

## Consistency between arbitrary sizes

For 0<m<n, let r be the highest radix digit where m and n differ. Their higher digits coincide and d_new[r]>d_old[r]. A single supplied higher-prefix hash is used when reconstructing both checkpoints. The proof supplies the nonzero old and new frontier nodes at and below r, with the exact counts and ordering derived from the two sizes.

At level r, the old and new frontier nodes cover the same aligned interval. Prove agreement of their first d_old[r] children with the existing polynomial-divisibility proof. If m has a nonzero remainder below this level, authenticate the new node's child at position d_old[r]. That child is full, because the new digit is larger. Continue inside it.

At each lower visited level l, compare the old frontier node with this authenticated full new node on the first d_old[l] children. When the digit is zero, use the canonical zero commitment and vacuous local prefix proof. If lower old records remain, open the next full new child and continue. Stop as soon as the old remainder is zero. The old lower frontier nodes are already authenticated directly by the old checkpoint, so no old-parent boundary opening is needed.

This checks every old record via the exact prefix relation; it does not sample records or depend on a query distribution. Empty-prefix proofs are canonical and vacuous. Equal-size proofs require identical checkpoints and empty proof data. Wrong path lengths, frontier counts, higher-prefix presence, contexts, endpoint order, and capacity bounds are rejected.

For example, with widths `2,2,2,2`, size 13 has frontier intervals `[0,8)`, `[8,12)`, and `[12,13)` at levels 3, 2, and 0. At size 14 the last interval becomes `[12,14)` at level 1. The higher fold for the first twelve records is shared. Consistency opens the new level-1 node's first full child and then checks preservation of that child's first record against the old level-0 frontier. The unchanged higher records and the final old record are both covered, with no old-parent boundary opening.

## Cost derivation

Let I[l]=floor(n/C[l-1]). This is exactly the number of completed-child insertions at level l after n appends. Each insertion costs O(B[l]) group/field work, including the existing public witness-update formulas. Therefore total append work after parameter setup is

```text
O(n + sum_l I[l] B[l])
  <= O(n (1 + sum_l B[l]/C[l-1])).
```

Carry traversal and the forward-prefix assignments satisfy the same bound: they visit a level only when a completed child is inserted there. This analysis counts publication of every root. Vector allocation is amortized, and a single large carry still has a large worst-case cost.

Use the summable schedule from [SPACE_TIME_RESEARCH.md](SPACE_TIME_RESEARCH.md): B[0]=2, and subsequently B[l]=2^max(1,floor(log2(C[l-1])/2)). It has h=Theta(log log N), sum_l B[l]/C[l-1]=O(1), and sum_l B[l]^2=O(N^(2/3)). Thus **append with maintained root becomes O(1) amortized**, replacing the original implementation's Theta(h) active-path work. Worst-case append remains O(N^(1/3)+h); no constant worst-case theorem is claimed.

For storage, every allocated node contains at least one completed child. A node with t>0 children has O((t+1)B)=O(tB) cached points. Summing at one level gives O(I[l]B[l]); summing over the schedule gives O(n) cached points. The per-level vectors, frontier slots, counters, and hash prefixes add O(h) metadata. The capacity-dependent empty-path cache term is removed; shared setup storage is not.

| Resource | Completed-child forest under the summable schedule |
|---|---|
| Shared parameter derivation and storage | O(N^(2/3)) operations / group elements |
| Log-state initialization, after parameters exist | O(h), with no allocated proof-cache nodes |
| Append including root | O(1) amortized; O(N^(1/3)+h) worst case |
| Current checkpoint retrieval | O(1) |
| Historical checkpoint and arbitrary proof generation | O(h) work and output |
| Inclusion/consistency verification and payload | O(h) cryptographic operations / elements |
| Historical authentication state, excluding parameters | O(n+h) |
| Full state including parameters and bounded-size records | O(n+h+N^(2/3)) |
| Detached verifier parameters | O(h) |

For inclusion, ordinary witness generation now copies cached points; the O(h) work includes encoding, hashing, and writing the proof. Prefix generation subtracts cached quotient points and copies authentication witnesses. These operation types must remain distinct from verification's pairings in a concrete comparison. Unbounded record lengths also require their input, output, and storage costs to be added.

The square-capacity schedule does **not** inherit constant amortized append: its ratio sum is Theta(h). The implementation supports arbitrary validated schedules, but the claimed constant bound belongs to the summable family. As before, a fixed laboratory cap of width 256 is not an implementation of the entire unbounded asymptotic family.

## Conditional security argument

This is a reduction outline for disagreement games, not a machine-checked proof or an independent audit. It uses the assumptions and correctly authenticated public-power distribution in [ALGEBRAIC_SECURITY.md](ALGEBRAIC_SECURITY.md): the stated two-source SBDH assumption, evaluation binding for divisor authentication, and collision resistance of the byte/field encodings. The hash frontier adds ordinary collision resistance for its domain-separated SHA-256 encodings. No secret update map or unauthenticated divisor is introduced.

**Frontier binding.** For a fixed context, size, and selected interval, two accepted frontier paths with different selected commitment encodings yield a hash collision: peel the fixed-length forward folds backwards to the selected node hash. The canonical size-dependent shape is essential. The same argument applies to a higher prefix shared by a consistency proof and to individual nodes in its supplied lower frontiers.

**Inclusion binding.** Frontier binding equates the selected node commitments in two conflicting accepted inclusions. Ordinary evaluation binding and child-encoding collision resistance then permit descent to the differing record, exactly as for a full node in the existing hierarchy.

**Prefix disagreement.** Consider a position below m with conflicting accepted inclusions at m and n and an accepted consistency proof. If it belongs to the common higher frontier, the common prefix hash and inclusion binding rule out the conflict. Otherwise its new inclusion starts in the level-r frontier interval. Reconcile the consistency proof's new boundary nodes with that inclusion using ordinary opening binding. At the old frontier level containing the position, the local divisibility proof preserves the corresponding child slot. A disagreement there violates the node prefix-disagreement result already reduced to SBDH; agreement permits descent inside the same full child until inclusion binding reaches the record. No claim about unqueried-data availability or knowledge extraction is needed for this game.

The canonical empty and equal cases reduce respectively to a vacuous statement and inclusion binding. Checkpoint authentication, freshness, authorized submissions, and communication between observers remain external obligations. The forest is a positional log, not a complete-key dictionary or a new map/log correspondence protocol.

Both direct and randomized verification are implemented. Batching uses the same queued equations and common-key checks as [AGGREGATION_RESEARCH.md](AGGREGATION_RESEARCH.md), after structural validation. The additional 1/p error bound assumes fresh independent private verifier coefficients for a fixed proof; the CSPRNG qualification and setup provenance requirements remain unchanged.

## Evidence and unresolved comparison

Tests enumerate all small historical positions and prefix pairs for uniform and unequal schedules, including full-capacity endpoints. Roots are independently recomputed from record partitions and flat basis sums. Proofs are verified after dropping the log and prover parameters. Other tests cover conflicting histories, modified quotient/authentication/boundary witnesses, malformed frontier shapes, rejected updates at capacity, exact insertion and cache counts, and mixed-key batch rejection before consuming randomness.

The new [experiment](../examples/forest_scaling.rs) uses identical records, capacities, schedules, and public parameters for the active-path and forest implementations. It retains current first/middle/last and historical queries, publishes every root, and includes the cached hash log and the published belt append comparator. Setup is counted separately; public setup seeds are insecure. [The measured results](GENERAL_LOG_BENCHMARKS.md#completed-child-forest) confirm 25–26% fewer cached group elements and 19–31% lower append latency within the candidate family, with much faster historical proof generation. They also show larger inclusion payloads and persistent large losses to the hash references. They do not establish practical SOTA superiority.

Forward-folded forests and algebraic commitment hierarchies are established ingredients; see the [MMB paper](https://arxiv.org/abs/2511.13582), [AAD](https://eprint.iacr.org/2018/721), and [ASVC](https://eprint.iacr.org/2020/527). The present schedule, cache, and boundary-proof analysis is this repository's construction study. A search that did not find an identical construction is not evidence of novelty.

The result improves the earlier candidate's append bound and removes its empty-path cache term. It does not improve upon the belt's constant worst-case append, remove public parameters, give sublinear total record storage, or establish that pairing verification is faster than hashing. A qualifying combined SOTA result remains open.

The later [deferred-maintenance study](DEFERRED_WITNESS_RESEARCH.md) derives a one-delta representation for unfinished witness rows. The [complete integration](DEFERRED_FOREST_RESEARCH.md) now exposes `ForestLog::new_deferred`, with a deadline scheduler, identical checkpoint/proof values and arbitrary historical queries even if appends stop. Under the summable schedule its worst per-record witness and commitment arithmetic is O(h); queries to unfinished entries pay a correction. The default eager mode retains the bounds and exact cache counts above. The follow-up measures both modes against the hash controls and states the remaining allocation and security limits.
