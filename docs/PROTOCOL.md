# Protocol and cost accounting

This document describes the current code, not features inherited merely by citing another protocol. See [SECURITY.md](SECURITY.md) for its assumptions.

## State and semantics

A record is `r_i = (i, key, value)`, with consecutive indices starting at zero. Records are appended, never modified in place. A key may have multiple values, including repetitions and empty values. A lookup returns **every ordered record** for that key before the checkpoint. An absent key returns a verifiable empty result.

`Record::encode` uses a fixed version prefix, a big-endian u64 index, a u64 key length, the key, a u64 value length, and the value. JSON is an exchange format; hashing uses this canonical binary encoding.

A dictionary checkpoint is `(size, log_root, map_root)`. `Checkpoint::id` hashes all fields with domain separation. It is not a signature and does not include a service origin. An integrating authentication layer must bind the origin, protocol version, and checkpoint together.

## Ordered log

Leaves are `SHA256(0x00 || record)`, internal nodes are `SHA256(0x01 || left || right)`, and the empty root is `SHA256(empty)`, following the [RFC 6962 tree-hash definition](https://www.rfc-editor.org/rfc/rfc6962.html#section-2.1). Only completed perfect subtrees are cached; append does not fold the right boundary into a single root.

Across n appends there are exactly n leaf hashes and `n - popcount(n)` merges. The cache therefore contains exactly `2n - popcount(n)` hashes. An append takes O(log n) hashes in the worst case and O(1) amortized. Publishing a root folds up to `popcount(n)` peaks. **Publishing one root after every append incurs this additional cost.**

The inclusion path's shape is determined by `(size, index)`. Missing and trailing siblings are rejected.

A consistency proof contains the old prefix's peaks and the canonical dyadic decomposition of the appended interval. The verifier reconstructs the old root, appends aligned subtrees, and compares the new root. This applies [compact ranges](https://github.com/transparency-dev/merkle/blob/main/docs/compact_ranges.md); its **proof encoding is not the RFC 6962 consistency-proof wire format**. Equal-size checkpoints require an empty proof and identical roots. The empty tree has one canonical root.

## Complete key histories

Keys are addressed by a full 256-bit, domain-separated SHA-256 hash, rather than a `2 log n`-bit truncation. Each map leaf commits to `(key_hash, count, chain)`, with

```text
chain_0 = H_tag("history-empty")
chain_{j+1} = H_tag("history-step", chain_j, encode(record_j))
```

The count explicitly binds the history length. A verifier checks the original key, strictly increasing global indices below the checkpoint size, the number of records, and the chain recomputed from its empty state. Returning k values includes their output cost.

The authenticated map is a canonical sparse binary Merkle tree of depth 256, with a defined empty hash at each depth. Internally, compressed paths require U leaves and U-1 forks for U distinct keys. Forks cache both child roots at the fork's immediate child depth. Unchanged sibling paths are not repeatedly expanded during an update or query. Skipped levels on the changed path are expanded when computing hashes.

Thus storage is O(U) nodes, while verification still performs 256 binary levels. **Compressed proofs do not turn this verifier into an O(log U)-hash verifier.**

Proofs carry only non-default sibling hashes and their depths. Depths must strictly increase within 0..255; explicitly carrying a default sibling is noncanonical and rejected. Inclusion and absence share the same fixed tree shape.

## Latest values and suffix absence

`LatestProof` authenticates the same map head as a complete-history lookup, but returns only the final record and the preceding chain hash. Verification checks the exact key, the global index below the checkpoint size and the final history-step hash. For a first version, the preceding hash must be the defined empty history chain. An absent map leaf requires an absent record payload. The server retains one additional 32-byte predecessor hash per current key head; authenticated encodings and roots are unchanged.

This proves latest-by-key relative to an audited checkpoint: substituting a different last record under the same correct head would yield a collision in the framed final hash link. It does not independently prove that the map matches the log. [SCENARIOS.md](SCENARIOS.md) gives the exact conditional argument and distinguishes the stronger key interface from the positional forest.

A latest witness also proves absence of that key from `[start,size)` when it is absent globally or its latest index is less than `start`. `verify_suffix_absence` validates `start<=size`, verifies the latest witness and checks this inequality. The bound and checkpoint must be pinned by the caller. Historical dictionary queries still reconstruct their endpoint map; this change does not add a persistent map archive.

## Binding the two roots

Ordered-log consistency alone does not prove that `map_root` contains the histories represented by the log. An `AuditProof` therefore includes every new record and its key's pre-update authentication path.

Starting from the trusted old checkpoint, the verifier checks the old leaf, derives the unique new count and history chain, replaces that leaf under the same path, and appends the identical record encoding to the log frontier. Finally, it checks both new roots and the new size. `Auditor::advance` changes its trusted state only after the entire verification succeeds.

Bootstrap from `Checkpoint::genesis()`. Using `from_trusted_checkpoint` explicitly introduces trust in an already audited checkpoint.

Only rely on audited checkpoints. An interval audit establishes a valid extension between its endpoints. It does not automatically authenticate every other intermediate checkpoint the server may have published. To cover every published epoch, process and authenticate the bulletin board's checkpoints in order. A later endpoint cannot retroactively certify unchecked intermediate responses.

## Costs of this implementation

Let n be the number of records, U the number of distinct keys, k the returned history length, d the audit interval length, λ=256 the map depth, and s the number of non-default siblings. The table assumes bounded-size records. Hashing, copying, comparing, and returning arbitrary-length inputs additionally costs their actual byte lengths.

| Operation | Server work | Proof / communication | Verification |
|---|---|---|---|
| Ordered-log append | O(1) amortized, O(log n) worst-case hashes | None | Not applicable |
| Current or historical log root | O(log n) hashes | 40-byte logical checkpoint | Does not authenticate itself |
| Positional inclusion | O(log n) | O(log n) hashes | O(log n) hashes |
| Log prefix consistency | O(log n) | O(log n) hashes | O(log n) hashes |
| Dictionary append | O(λ + log U), plus worst-case O(log n) log work | None | Not applicable |
| Current latest / key absence / suffix absence | O(λ + log U) | At most one record, leaf metadata, s siblings and one predecessor hash | O(λ) |
| Current complete-key lookup | O(λ + log U + k) | k records, leaf metadata, s siblings | O(λ + k) |
| Dictionary interval audit | O(n(λ + log U)) upper bound, rebuilding on demand | d records and map paths, O(log n) old peaks | O(dλ + d + log n) amortized |
| Historical dictionary reconstruction | O(n(λ + log U)) upper bound | Not applicable | Subsequent queries as above |

Log sizes use u64, so implementation recursion never exceeds 64 levels. For randomly distributed keys, s is typically around log U; the adversarial worst-case bound is λ. No implemented VRF is assumed to justify an expected bound.

The server stores records, per-key index lists, current heads and their predecessor hashes, completed log subtrees, and the current map: O(n + U) fixed-size elements plus input bytes. It does not retain every historical update path. This saves storage but requires reconstruction for historical maps and audit-proof generation. Benchmark reports distinguish JSON bytes from logical hash bytes.

**This baseline deliberately pays for explicit incremental auditing. It does not match AAD or IRONDICT's succinct-auditing functionality.**
