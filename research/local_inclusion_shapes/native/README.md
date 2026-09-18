# Native direct inclusion verifier

This crate implements the arithmetic path algorithm in the
[parent note](../README.md), including the one far-boundary selection.
It accepts the same digest-only binary proofs as the previous compact
verifier and uses its unchanged sized SHA-384 hash encoding. It creates
one path, not a complete metadata tree for the endpoint.

From the repository root:

```
python3 research/local_inclusion_shapes/golden.py
cargo test --release --manifest-path research/local_inclusion_shapes/native/Cargo.toml
```

Six tests pass. They check all positions at all source lengths through 129
for binary MMB and nested thresholds zero and eight, verify saved proofs
after dropping the server, and compare 843 independent full-tree Python
path fixtures extending to the admitted u64 capacity. Synthetic opaque
siblings at large endpoints test both verifiers against the same arbitrary
accepted root; they do not assert that an enormous history was stored.
Malformed proofs, wrong records and positions, context changes, wrong
topologies, unsupported thresholds and overflowing endpoints are rejected.
The far-boundary regressions perform one selection with at most six
portable population-count steps and at most three nearby boundary probes.

`path` checks the complete interval coverage before returning public sizes
and directions. `DirectVerifier` checks the exact digest count, hashes the
supplied record, closes the derived path and checks the checkpoint root.
There is no new cryptographic assumption or cached trusted server state.
Conditional positional binding is inherited from the ordered, sized hash
computation; concrete security, signatures, data availability and network
framing remain outside this research crate.

The code uses ordinary 64-bit bit operations and population counts, with
no BMI2/PDEP requirement or lookup table. The unbounded word-model analysis
still charges O(log word bits) for selection. Fixed u64 capacity is not a
proof that arbitrary mathematical word operations have constant bit cost.

This implementation checkpoint establishes correctness checks only.
Historical prefix consistency is still handled by the previous verifier.
Compact historical proof generation still reconstructs absent bagging
hashes. Neither operation is accelerated by a faster inclusion verifier.

The client benchmark uses the same checkpoint, record and sibling values
for three methods: sized verification, the previous reconstructed canonical
verification, and direct canonical verification. The canonical methods use
the very same digest vector. It rotates method order across matching seeds
and separately times direct shape derivation. Source append, proof generation,
checkpoint retrieval and public-program compilation are outside the client
verification timer. They are not silently attributed to the new algorithm.

```
cargo build --release --manifest-path research/local_inclusion_shapes/native/Cargo.toml
python3 research/local_inclusion_shapes/bench.py --output /path/to/new-results.json
```

Default runs cover three binary topologies, five source lengths, three
repetitions and seven query modes. Source lengths include powers of two,
powers of three and a nonpower. Uniform historical queries are included;
no client cache or recent-query distribution is required by the algorithm.

The completed [paired measurements](../MEASUREMENTS.md) preserve all 45 runs
and measured-source fingerprints. Direct verification closes most of the
canonical-reconstruction overhead; it is not generally faster than sized
verification and does not improve proof generation.
