# Historical proof reference for Merkle Mountain Belts

Status: implemented prior-art comparator, 2026-09-09. This is benchmark support, not a new ATS construction, a deployed service, or an interoperable MMB wire protocol. The [manager](../examples/support/belt.rs) and [historical proof module](../examples/support/belt_proofs.rs) support arbitrary historical checkpoints, positional inclusion, and prefix consistency. They do not select queries by frequency or restrict access to recent entries.

The reference follows the delayed-merge and double-bagging topology in Cevallos, Hambrock, and Stewart's [The Merkle Mountain Belt](https://arxiv.org/abs/2511.13582), Sections 3, 5, 6, and Appendix B. It uses this repository's SHA-256 leaf/branch domains and omits unary bagging nodes. Accordingly, roots differ from RFC tree roots, and compatibility with the authors' implementation is not established.

## Recovering archived mountain nodes

The manager already retains leaves and completed binary mountain roots in append order. Historical serving adds no persistent proof index or bagging archive. Let a perfect subtree start at zero-based leaf offset s, have height h, and contain w=2^h leaves. Require s to be divisible by w. Appendix B's padded archive layout gives its position

```text
p = 2s + 3w.
```

Positions zero and powers of two are holes. Since p/w is odd and at least three, p itself is not a power of two. There are floor(log2 p)+2 holes at or before p, so its zero-based index in our packed archive is

```text
packed_index = p - floor(log2 p) - 2.
```

This is arithmetic addressing into existing storage, rather than another hash table. The implementation checks alignment, height, arithmetic overflow, birth availability, and the resulting array bounds. A non-leaf mountain at (s,h) first exists after append s+w+w/2-1; a leaf first exists after append s+1. A bagging join can already have the shape of a perfect tree before that physical mountain is archived. The proof topology retains explicit bagging children to reconstruct this case correctly.

For size n>0, let t=floor(log2(n+1)). The peak at position j counted from the right has height j+bit_j(n+1), for 0<=j<t. The implementation builds these t peaks in chronological order and reconstructs their range and belt joins. Perfect mountains remain implicit until a query opens them. This builds O(log n) metadata rather than reconstructing n leaves.

## A canonical common cut for consistency

For endpoints 0<m<n, the verifier independently derives both tree topologies from their sizes. Every node has an interval [a,b) and an exact ordered-tree shape. Perfect shapes are identified by height; other shapes are interned ordered pairs of child shapes. Both endpoint trees share the same interner. Shape equality uses ordinary exact key equality, not a cryptographic assumption or a prover-supplied label.

Traverse the new tree in order and stop at a node when either:

- Its entire interval is new: a>=m.
- Its entire interval is old: b<=m, and the same interval and ordered shape occur as a subtree of the old tree.

Otherwise open its two children. The stopped nodes form a cut covering [0,n). Its prefix covers [0,m), with identical subtree interpretations at both endpoints. The prover supplies just those hashes in the derived order. It supplies no coordinates, directions, shapes, or closing instructions. Verification requires exactly the expected number of hashes, closes the old prefix and the full new cut separately, and compares both roots to the supplied checkpoints.

This greedy cut is no larger than any compatible common cut: whenever it stops, it replaces some nodes of the other cut by one ancestor; whenever it descends, no compatible cut could have stopped at that ancestor. Induction over the new tree establishes this coarsening property. The paper's Section 6 constructs such a cover using the first new leaf's membership path and additional openings needed for the old root. Lemma 23 bounds that cover by O(log(d+1)) hashes for d=n-m. Thus the same asymptotic hash-count bound applies here. This argument transfers a published cover bound; the small-test constant below is not a separately proved tight bound.

The empty-prefix case has an empty proof and requires a canonical empty root. Equal-size proofs are empty and require identical checkpoints. Rollback and out-of-range endpoints are rejected.

## Conditional soundness

Fix a valid size and the deterministic topology. Leaf hashing is H(0x00 || record); branch hashing is H(0x01 || left || right), with fixed-length child hashes. For any accepted inclusion proof disagreeing with an honest record at the same position under the same root, follow the two computations upward from that leaf. Either distinct leaf encodings have the same hash, or the first point where differing child hashes yield the same parent supplies a collision in H. The verifier derives path direction and length from the size and index, so a proof cannot change this interpretation.

For consistency, the verifier uses the very same hash for each old-prefix cut node in both root computations. Compare these computations with two honestly committed logs. Without a hash collision, every cut hash agrees with the corresponding honest subtree hash at each endpoint. If any old record differs, it lies in a shared cut node. Its interval and shape are equal at both endpoints, so descending that node yields a leaf or branch collision. This gives disagreement soundness under collision resistance; it does not prove knowledge of every record or data availability for arbitrary roots chosen by an adversary.

Checkpoint authentication, freshness, authorization of appends, and communication that exposes split views remain external. Hash assumptions and implementation correctness remain necessary. The tests below are evidence about code behavior, not an unconditional security guarantee or a machine-checked reduction.

## Complete cost accounting

Let n be the requested new endpoint, d=n-m for consistency, and r=n-i for an inclusion index i. Bounds count fixed-size hashes and word operations separately from processing the record bytes.

| Operation or state | Reference cost |
|---|---|
| Append and current root | At most five internal hashes plus one leaf hash; O(1) logical manager changes |
| Allocating archive and arena vectors | Amortized; individual reallocations are not constant-time |
| Current checkpoint | O(1) |
| Arbitrary historical checkpoint | O(log n) metadata and hashing work |
| Inclusion payload | At most 2 floor(log2 r)+3 hashes, using the published topology bound |
| Consistency payload | O(log(d+1)) hashes |
| Inclusion/consistency generation, overall | O(log n) expected metadata work and at most O(log n) hash reconstruction |
| Detached verification, overall | O(log n) expected metadata work plus O(proof hashes) hash work |
| Temporary query metadata | O(log n) words and hashes; released after the query |
| Retained archive at stored size L | Exactly 2L-floor(log2(L+1)) hashes |
| Retained peak/range manager | O(log L) words and hashes |
| Public parameters and setup | Hash-function choice and fixed encoding rules; no algebraic SRS |
| Raw records | Not retained by this reference; a recoverable service must account for them separately |

The expected qualifier reflects Rust hash maps/sets used for exact metadata interning and lookup. Hash-map collisions do not alter equality or cryptographic soundness. The algorithms construct O(log n) nodes even when d=1 or r=1. Consequently, this implementation does **not** claim O(log(d+1)) or O(log r) total CPU time for short proofs. The paper's Section 6, footnote 7, explicitly excludes closing-instruction computation and communication from its hash-focused accounting. The benchmark includes our metadata construction.

Current proof generation reuses the manager's cached range and belt hashes. Historical generation obtains mountain roots from the packed archive and reconstructs the necessary bagging joins. These historical costs are not hidden in append time or an unreported persistent cache.

## Validation and measurement

The four proof tests cover:

- Archive addresses against independently computed perfect-tree roots through 4,096 records, including node birth times and unavailable addresses.
- Every historical endpoint, every valid inclusion position, and every prefix interval through 129 variable-length records. Saved proofs verify after dropping the server and records. Additional checks issue proofs immediately after each append, before future merges can create missing mountain roots, and compare live bag caches with independent reconstruction.
- Changed records and proof hashes, extra and missing hashes, conflicting histories, rollback, invalid empty roots, equal-size disagreement, invalid indices, oversized checkpoints, and JSON round trips.
- Topology construction at endpoint sizes near 2^20, 2^40, and the supported u64 limit, without allocating those logs. Synthetic cut hashes test detached closing and bounded metadata. These are shape tests, not claims of storing or benchmarking enormous histories. The tested conservative cut-size bound is not a tight theorem.

The two existing manager tests independently reconstruct every root through 65,537 records and check hash counts, reuse, and size-limit behavior. All six tests run as part of the `belt_scaling` example test target; normal builds of that older example still measure append only.

[The general-query experiment](GENERAL_LOG_BENCHMARKS.md#published-belt-historical-queries) records all samples, source fingerprints, and costs at 4,096, 65,536, and 1,048,576 records. Short recent/increment proofs coexist with larger old-record proofs. This is a stronger comparator for continuing ATS research, not evidence of a new general SOTA construction.

```sh
cargo test --locked --example belt_scaling
cargo run --locked --release --example belt_queries
```
