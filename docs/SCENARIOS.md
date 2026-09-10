# Two transparency research scenarios

Updated 2026-09-10 following the user's explicit request to optimize both interfaces. Neither scenario currently has a verified new SOTA result. This document keeps the original general-log objective and makes the additional key-query objective explicit; success in one does not silently stand in for success in the other.

## Required interfaces

For a checkpoint of an ordered log `L[0..n)`, define the ordered key history

```text
Hist(k,n) = [(i,L[i]) : 0<=i<n and key(L[i])=k], in increasing i.
Absent(k,n) <=> Hist(k,n) is empty.
Latest(k,n) = the final element of Hist(k,n), or absent.
SuffixAbsent(k,a,n) <=> for all a<=i<n, key(L[i]) != k.
```

Membership at a position, prefix consistency, key absence and latest-by-key are different predicates. In particular, inclusion of an old record remains valid after a newer value for the same key is appended. The last *global* record and the last record *for one key* must not be conflated. All statements are relative to a specified authenticated checkpoint; its real-world freshness is a separate requirement.

| Requirement | Positional-log scenario | Key-transparency scenario |
|---|---|---|
| Arbitrary byte records, duplicate keys/values | Required | Required |
| Positional inclusion, current and historical | Required | Required |
| Sequence prefix consistency, arbitrary historical endpoints | Required | Required |
| Key non-membership at a checkpoint | Optional extension | Required |
| Latest value for a key | Optional extension | Required |
| Suffix non-membership for a key | Optional extension | Required, or obtained from a sound latest query |
| Complete ordered key history, with no omissions | Optional extension | Required; charge output length u |
| Verifiable correspondence of any index with the same log | Required if an index is relied on | Required |
| Arbitrary query frequency, queried positions and keys | Required | Required |

The positional scenario remains relevant to a general append-only log. The key-transparency scenario is stronger. If one construction satisfies the stronger interface while matching the other construction's operation bounds, setup, total storage, historical support, security assumptions and measured performance, it dominates that comparison. A short query alone does not establish this: index updates, proving correct transitions and auditor responsibilities must also be counted.

For every candidate, record setup and capacity growth; append and checkpoint publication; proof generation, verification and complete communication; current and historical state; client state; and any scan, batch or auditor work. Keep hashes, scalar arithmetic, group operations and measured time distinct. Absence of a queried key means that no record has that key. It does not directly prove absence of a particular value under an existing key, an arbitrary byte substring or an arbitrary application predicate.

## Current implementations, without combining their best columns

Let N be the algebraic forest's configured capacity, `h=Theta(log log N)` under its specified summable schedule, n the current record count, U the number of distinct keys, u the requested key's history length, and lambda=256 the hash map's fixed depth. Bounded-size records are assumed in this table. The hash dictionary uses BTreeMap indices, so its server-side `log(U+1)` work is retained.

| Operation/resource | Deferred algebraic forest | Hash dictionary baseline after this change |
|---|---|---|
| Append, excluding setup | O(1) amortized; O(h) worst arithmetic | O(lambda+log(U+1)) amortized; add O(log n) worst log merge work |
| Publish/retrieve current checkpoint | Maintained during append; O(1) retrieval | O(log n) log-root folding |
| Positional inclusion and sequence consistency | O(h) generation, verification and elements | O(log n) generation, verification and hashes |
| Current key absence | No native short proof | O(lambda+log(U+1)) generation; O(lambda) verification and proof bound |
| Current latest-by-key | No native short proof | O(lambda+log(U+1)) generation; O(lambda) verification and proof bound, one record |
| Current suffix key absence | No native short proof | Same as latest; compare the latest index with the requested start |
| Complete current key history | No native short proof | O(lambda+log(U+1)+u) generation; O(lambda+u) verification/output |
| Historical key queries | No native short proof | Rebuild the map at endpoint b in O(b(lambda+log(U+1))) upper-bound work, then query |
| Map/log correspondence | No key index integrated | Explicit replay audit; b new records require O(b lambda + log n) verification/communication upper bounds |
| Audit proof generation | Sequence prefix proof above | Reconstruct prior map; O(n(lambda+log(U+1))) upper bound for endpoint n |
| Retained server state excluding record bytes | Full tables: O(n+h+N^(2/3)); compact option: O(n+h+N^(1/3)) without ordinary precomputation | O(n+U); an added 32-byte predecessor hash per distinct key |
| Algebraic SRS | Required by candidate | None |

Proof bounds include the one returned record where present; add actual byte lengths for unbounded records. Materializing a b-record audit additionally requires O(b lambda+log n) output/temporary space and a reconstructed dictionary during generation; the retained-state row does not include this transient proof. The forest's worst bound counts arithmetic, not a strict worst-case guarantee for Rust allocation and copying. Its implementation has finite capacity and width limits. The hash map verifies every one of its 256 levels even when paths are compressed. Fixing lambda makes some hash-query bounds constant in n; it does not erase BTreeMap work, checkpoint publication, audit work, historical reconstruction or large constants.

The hash dictionary's latest and suffix interfaces are implemented by this change. They are **not** capabilities newly added to `ForestLog`. Historical map reconstruction, the explicit correspondence audit and its storage tradeoff remain as documented in [PROTOCOL.md](PROTOCOL.md). The reference AAD/Merkle²/dictionary comparisons must use the key-transparency scenario with their actual interfaces and assumptions; the positional comparison must use common positional operations. No new third-party complexity claim is inferred from this table.

## Final-link latest witnesses

The existing dictionary map already commits to the complete per-key history via

```text
chain_0 = H_tag("history-empty"),
chain_j = H_tag("history-step", chain_(j-1), encode(record_j)),
head = (key_hash, count=u, chain_u).
```

The map and log are tied by the existing full transition audit. An audited head for key k is therefore the head of exactly `Hist(k,n)`. The new latest proof contains the usual map proof and, for a present key, just

```text
(record_u, chain_(u-1)).
```

The verifier authenticates the map head, checks the record's exact key and global index below n, and verifies the final hash link. When count=1 it additionally requires the prescribed empty chain. An absent map leaf requires an absent latest payload. The server retains `chain_(u-1)` alongside each current cached head; this adds one hash per distinct key and no new authenticated field. Record encodings, history chains, map roots, log roots and checkpoint encodings are unchanged.

**Conditional latest binding.** Assume the checkpoint was established by a valid correspondence audit from genesis or an explicitly trusted correct checkpoint, and assume collision resistance of the actual framed hashes. Map binding first fixes the correct head. If an accepted last record differs from the actual final record of that history, the verifier's final-link input differs from the actual final-link input but produces the same chain_u. Unique record encoding and length framing make this a hash collision. The reduction does not need to extract or verify the preceding history from the proof. The absence case follows from map binding. This is a conditional argument for the new interface, not an unconditional hash-security claim or an independent implementation audit.

The same witness proves suffix absence because

```text
SuffixAbsent(k,a,n)
  <=> Latest(k,n) is absent, or its global index is less than a.
```

The verifier pins `0<=a<=n` independently of the proof. Setting a=0 gives whole-log key absence. Setting a=n describes an empty interval and accepts any valid latest/absence witness. A suffix witness can disclose the latest record before the interval, so no privacy claim follows. A proof of an empty sparse-tree region may correctly serve more than one absent key; it need not be unique to a query string.

A signed or hashed pair of roots is still not enough to establish correspondence. The tests deliberately combine a current log root with an older map root: the map-relative latest predicate accepts its old head, but the full audit and `Auditor::advance` reject the combined checkpoint. This preserves the distinction the stronger scenario requires.

## Rust interfaces and validation

The [dictionary implementation](../src/dictionary.rs) adds `LatestProof`, `LatestWitness`, `Dictionary::latest`, `Dictionary::prove_suffix_absence`, `verify_latest` and `verify_suffix_absence`, plus corresponding `Auditor` methods. `LatestProof.latest=None` encodes authenticated absence. The [CLI](../src/main.rs) provides current or reconstructed historical queries:

```json
{"op":"latest","key":"alice"}
{"op":"latest","key":"alice","size":100}
{"op":"suffix_absence","key":"alice","start":80}
```

The suffix request returns an error if the key occurs in the requested interval. The caller must pin the checkpoint, key and start bound when invoking detached verification:

```sh
ats verify-latest CHECKPOINT.json KEY PROOF.json
ats verify-suffix-absence CHECKPOINT.json KEY START PROOF.json
```

As with existing commands, obtaining both a checkpoint and proof from one untrusted response supplies only internal consistency; establish the checkpoint and audit separately.

The [new conformance tests](../tests/latest.rs) enumerate all 32 binary-key histories of length five, all six historical endpoints and three query keys, including an absent key. They check 576 latest answers against reverse scans and complete-history lookups, and 2,016 suffix predicates against direct interval scans. Proofs round-trip through JSON and verify after the dictionaries are dropped. Additional tests cover stale but valid inclusion proofs, repeated values at different indices, changed records/predecessors, false absence, malformed map paths, invalid bounds and the correspondence-audit boundary. The CLI test covers current, historical and absent latest responses plus valid/invalid suffix bounds and detached verification.

The [measurement example](../examples/latest_queries.rs) compares final-link latest proofs with the previous complete-history way to obtain the latest record. It varies both U and u, counts retained predecessor payload and reports the full genesis-to-checkpoint audit separately. These measurements concern the existing hash baseline; they are not a benchmark against AAD or a completed algebraic dictionary.

## Measured key-query improvement

The [retained artifact](../benchmarks/latest-queries-2026-09-10.json) records three sequential processes with seeds 2900–2902, six fixtures per process and twenty query rounds per fixture. Fixture order reverses in the odd process; latest and full-history measurements alternate order by round and process. All cases return the same latest record using the two methods. Current checkpoint calculation and full correspondence auditing are measured separately. No historical-map query speedup or third-party performance advantage is claimed.

Median query times over sixty rounds per row, in microseconds:

| Distinct keys U | Versions u | Latest generation | Full-history generation | Latest verification | Full-history verification | Latest JSON bytes | Full-history JSON bytes |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 0.292 | 0.334 | 62.312 | 62.355 | 502–505 | 363–366 |
| 64 | 1 | 0.375 | 0.375 | 61.562 | 61.834 | 1,303–1,317 | 1,164–1,178 |
| 64 | 16 | 0.334 | 0.667 | 61.750 | 70.604 | 1,304–1,333 | 2,141–2,168 |
| 64 | 256 | 0.375 | 5.688 | 60.666 | 198.312 | 1,308–1,323 | 18,045–18,060 |
| 64 | 4,096 | 0.459 | 67.187 | 60.729 | 2256.167 | 1,308–1,330 | 274,246–274,264 |
| 4,096 | 16 | 0.417 | 0.730 | 61.624 | 70.042 | 2,258–2,267 | 3,108–3,118 |

For U=64 and u=4,096 (n=4,159), median full-audit generation takes 257.620 ms and verification takes 503.878 ms. This cost remains in the stronger scenario. The extra predecessor-hash payload is 2,048 bytes at U=64 and 131,072 bytes at U=4,096. Whole-process RSS ranges from 25,591,808 to 29,065,216 bytes and includes the dictionary, retained output, comparison history proofs and full audit proofs. It is not a measurement of just the new cache.

The one-version response is larger with the new witness because it carries an additional predecessor hash; both verification paths perform the same fixed-depth map authentication. Generation numbers below a microsecond are close to timer overhead. A one-key absence fixture also pays approximately 61 microseconds to reconstruct a long skipped sparse path, whereas the measured larger-key fixtures benefit from cached fork roots. These are measured cases, not a favorable-query assumption in the stated O(lambda) worst bound.

The Rust harness checks 360 measured latest proofs, 360 complete histories and 360 absence proofs, plus eighteen complete correspondence audits. The [independent Python collector](../benchmarks/collect_latest_queries.py) reconstructs all 26,199 input records, every per-key chain and all eighteen full log/map checkpoints. It checks both proof paths in each fixture (36 map proofs) and the final-link predecessor, using Python SHA-256 and a separate sparse-tree implementation. Thus the evidence checks unchanged root semantics as well as the new latest witness.

For the key-query change, formatting and Clippy with warnings denied passed, along with all 67 all-feature tests, 42 no-default-feature tests and 67 Rust 1.85 all-feature tests. These are finite conformance checks and do not prove cryptographic assumptions. That change modified no dependency or algebraic-forest implementation; subsequent forest work is recorded separately below.

Reproduce the local measurements on macOS:

```sh
cargo build --locked --release --no-default-features --example latest_queries
mkdir -p tmp
for seed in 2900 2901 2902; do
  /usr/bin/time -l target/release/examples/latest_queries "$seed" > "tmp/latest-queries-$seed.json" 2> "tmp/latest-queries-$seed.time"
done
python3 benchmarks/collect_latest_queries.py tmp tmp/latest-queries-reproduced.json
```

The time/RSS collector uses macOS tools; the Rust library and example do not require those environment probes. Measurements use Rust 1.98.1 on the Apple M4 Pro / Mac16,11 with macOS 26.6.2. Raw JSON, source fingerprints, timing boundaries and full latest/absence proofs are retained in the artifact.

## Continuing optimization criteria

For the positional scenario, the current unresolved issues include actual performance against hash references, complete capacity/setup costs and implementation-level assurance. The optional [compact public-table representation](COMPACT_PREFIX_TABLES.md) reduces retained prover parameters from O(N^(2/3)) to O(N^(1/3)) when ordinary precomputation is disabled. It preserves the forest's proof values and arithmetic bounds with larger append constants; setup work remains O(N^(2/3)). It does not provide key proofs or establish a practical SOTA result.

For the key-transparency scenario, this change removes the u-dependent cost from current latest and suffix-absence queries. The main remaining obstacles are a succinct correspondence argument with charged prover cost, faster arbitrary historical key queries, and a construction that preserves the positional candidate's append/storage advantages after adding the key interface. An O(h) target for short key proofs, with output-sensitive complete histories and near-linear total storage, is a research target rather than an achieved theorem.

The two scenarios will be evaluated separately. A result covering the stronger interface with matching costs would be preferred, but no cost or capability will be transferred between these two current implementations without an implemented and analyzed composition.
