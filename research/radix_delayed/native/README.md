# Native delayed-radix experiment

This isolated crate implements binary and ternary delayed mountains with
either forward-fold or nested binary-MMB bagging. It does not change ATS's
production-facing interfaces. Every append publishes and retains its root;
every historical root, inclusion, and ordered-prefix query remains available.

Run from the repository root:

```
python3 research/radix_delayed/golden.py
cargo test --release --manifest-path research/radix_delayed/native/Cargo.toml
```

The eight tests include 548 SHA-384 roots computed independently in Python,
covering all lengths through 129 plus larger binary and ternary boundaries
through 65,536. For four profiles, every inclusion and every prefix pair
through length 129 is generated, the server is dropped, and proofs are
checked by a verifier that retains only the public context. Additional tests
change records, positions, digests, sizes, context, bytecode and endpoints.
The focus-pointer merge calendar is compared with the integer birth formula
through 200,000 appends for each radix.
The preserved binary comparator is also checked against the binary-flat
specialization after each append through length 4,096.

`manager.rs` updates a bounded suffix of the original range partition. It
removes at most `b` mountain inputs, appends at most two local inputs and
three outer inputs, and performs at most one bottom merge per source append.
Assertions enforce these limits in every append. The stream comparisons
check that this implementation has the specified topology; they do not
replace the mathematical argument for all possible sizes.

The short bagging program is public and record-independent. It supports
truncation by changing its input count; a cached hash is reused only when
both immutable child identifiers match. A fixed capacity of 128 inputs
supports the admitted 64-bit source size for both radices. The calendar uses
the standard loopless reflected-radix Gray focus-pointer algorithm.

`proof.rs` uses sized, ordered child summaries. A prefix proof supplies one
ordered cut and two closing programs; the old program consumes exactly the
prefix of the same cut used by the new program. Each program must consume
all its input summaries and leave exactly its claimed public root. Inclusion
binds the requested position by summing sizes to its left at each step.

For arbitrary accepted roots, disagreement reduces to collision resistance
of these domain-separated encodings: matching parent digests bind arity,
ordered child digests and sizes, unless their hash preimages collide.
Descending both accepted computations therefore agrees on the cut interval
containing a protected position and then on its record. Leaf, empty, binary
and ternary tags are distinct. This argument is about positional binding
and prefix agreement; it supplies neither root signatures nor a global
anti-equivocation protocol. It is conditional on the hash assumption in the
adversary model, including a quantum adversary if post-quantum binding is
claimed. The code does not establish a concrete security level.

The archive stores every computed node and every checkpoint root. Its node
layout includes space for all `b` children even for binary bagging nodes, and
the storage counters charge that space. It does not implement ideal global
interning. Record payloads and signed checkpoints are separate obligations.
Allocation counts include vector capacities, manager state and the shared
program once, but not process RSS or allocator bookkeeping. Vec growth is
amortized: logical hash bounds do not imply a worst-case allocation latency.

Proof sizes charge all sized digests and structural fields using the logical
formats documented in the code. No network serializer/parser is supplied.
The generic closing-program verifier accepts mixed binary/ternary trees;
security does not depend on trusting a claimed canonical manager history.
A wire protocol would need framing and resource limits before allocation.

Build the benchmark with `cargo build --release --manifest-path
research/radix_delayed/native/Cargo.toml`. From the repository root, run
`python3 research/radix_delayed/bench.py --output /path/to/new-results.json`.
The runner uses one Linux CPU, sequential processes and shuffled profile
order. It checks every measured proof. Defaults cover three repetitions,
five source lengths including powers of two, powers of three and a nearby
nonpower, and all five implementations. Timings exclude program compilation
and public setup; setup time and size are reported separately.

Correctness is the result of this checkpoint. Arity changes alone are not a novelty claim.
Compact MMB storage with on-demand reconstruction remains a separate
mandatory comparator before claiming a storage improvement.
The subsequent [measured comparison](../MEASUREMENTS.md) preserves both
improvements and regressions; [THEORY.md](../THEORY.md) gives the structural
argument and its scope.
