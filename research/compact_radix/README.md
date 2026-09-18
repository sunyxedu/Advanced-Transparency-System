# Compact historical storage and proof-encoding comparison

Research checkpoint, 2026-09-18. This is a required comparison for the
[delayed-radix candidate](../radix_delayed/README.md), not a new commitment
primitive or a claim to have surpassed SOTA. Both the binary and ternary
profiles retain only completed perfect mountain hashes. Historical bagging
nodes and checkpoint-root arrays are not retained. A current root is still
computed after every individual record append.

The binary-flat topology and exact retained-hash count match the compact
MMB construction. The physical array layout differs: this implementation
stores a digest array per height, with direct index `start / b^height`.
This is a local reference implementation, not the MMB authors' software.
Every compared profile uses the same sized, domain-separated SHA-384
encodings as the preceding experiment; it does not claim RFC CT wire
compatibility.

## Cost model

For fixed radix b, the retained digest count is exactly

```
K_b(n) = n + sum_(h>=1) max(0, floor((n-delta_h)/b^h)),
delta_h = (b^(h-1)-1)/(b-1).
```

Thus `K_b(n) = b*n/(b-1) - O(log n)`. For b=2, this specializes to the
published MMB count `2n-floor(log2(n+1))`. For b=3, the leading constant is
1.5 instead of 2. This is the ordinary multiway-tree node-count saving, not
an asymptotic improvement below linear storage or a novelty claim.

The live manager uses the same bounded range updates and compiled bagging
program as the materialized candidate. Its registers store summaries and
the exact child summaries used to compute each cached result, rather than
references into an ever-growing bagging archive. Only current and stale
register buffers remain; their conservative bound is O(log^2 N) words for
declared capacity N. Every bottom node is appended once to its height array.
The level vectors have amortized growth; allocated capacity is reported
separately from retained digest payload. Raw records and signatures are
excluded symmetrically, just as in the preceding experiment.

The current checkpoint costs O(1). A historical checkpoint costs O(log n)
expected metadata and hash work. Historical proof generation builds O(log n)
query-local metadata and may reconstruct O(log n) bagging hashes, even when
the eventual inclusion or consistency proof is short. Perfect mountains
stay implicit until opened. Query-local shapes distinguish an explicit
bagging join from a physical archived mountain: those can have the same
tree shape before the delayed mountain's birth.

This experiment supports both sized proofs and canonical digest-only proofs:

| Format | Wire content | Detached verifier work |
| --- | --- | --- |
| Sized | Child sizes, ordered sibling digests, path slots or closing bytecodes | O(proof length) hash/word work |
| Canonical | Digests in a public deterministic order | O(log n) expected shape work plus proof hashing |

The sized verifier is reused unchanged from the previous experiment.
The canonical verifier independently computes the same ordered common cut
from the two public lengths. It uses the identical cut digest in both
closing computations and rejects extra or missing digests. It then invokes
the same checked hash computation. Thus it does not trust an unauthenticated
range description from the prover. Canonical encoding saves structural
fields by charging topology work to the verifier; this is an established
encoding tradeoff, not a free compression theorem.

All arbitrary-root positional/prefix binding claims remain conditional on
the hash assumption, exactly as in the preceding sized verifier. The code
does not provide signatures, anti-equivocation, indexed-key semantics,
data availability, or a network parser. These experiments preserve the
general ordered-log interface, including arbitrary historical endpoints.

## Reproduction and validation

From the repository root:

```
cargo test --release --manifest-path research/compact_radix/Cargo.toml
cargo build --release --manifest-path research/compact_radix/Cargo.toml
python3 research/compact_radix/bench.py --output /path/to/new-results.json
```

Six tests pass. They compare current and reconstructed historical roots
against 548 independent Python SHA-384 fixtures, and check every historical
pair and every inclusion position through 129 records in all four compact
profiles. Proofs are also checked against the materialized implementation.
Queries are issued before future mountain slots can exist; saved sized and
canonical proofs verify after dropping both servers. Mutations cover
digests, proof lengths, records, positions, context, malformed empty roots,
equal-size conflicts, rollback and oversized endpoints.

The benchmark runs binary-flat, binary-nested, ternary-flat and
ternary-nested compact profiles, plus the preserved materialized MMB
reference. All profiles have identical source/query seeds and record/hash
settings. Compact profiles measure both wire formats. Checkpoint retrieval
is timed separately because public checkpoint preparation is outside the
proof-generation timer. Query-local reconstruction is inside generation;
canonical topology reconstruction is inside verification. Unknown branch
counts are omitted from canonical-format results, not reported as zero.

No measurement advantage is asserted by this implementation checkpoint.
The compact binary profiles are necessary comparators for compact ternary
profiles; comparing only against the larger materialized archive would
overstate the storage result.
