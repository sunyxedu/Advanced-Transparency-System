# What the direct-path measurements do not establish

The 45-run experiment compares our three Rust clients. It does not time the
authors' implementation or establish novelty priority. The inspected upstream
revision and file fingerprints are preserved in
[prior-art-evidence.json](prior-art-evidence.json).

The MMB paper already gives arithmetic mountain addressing and sibling/parent
formulas in Appendix B, Lemma 24. Algorithm 1 uses a linked peak list and a
mergeable-pair stack. Section 6 assumes closing instructions and explicitly
excludes their communication and computation cost in footnote 7. Our direct
canonical client is an implementation of a narrower instruction-derivation
problem; it is not evidence that the published hash-count bound is wrong.
[Primary paper](https://arxiv.org/abs/2511.13582).

In the inspected author code, `S-n` derives the mountain heights from bits
of `n+1`; `belt-range-count` scans those bits using the local range-boundary
predicate. Thus mountain-bit formulas and boundary tests themselves are
already visible prior art.
[Pinned primitives/core.clj](https://github.com/w3f/merkle-mountain-belt-clj/blob/6ddec92b79f86540e37e22773f4a8981b8f62613/src/primitives/core.clj).

`co-path-internal-indices` uses arithmetic mountain-parent/sibling lookup,
then `co-path-ephemeral` follows parent relationships in the stored ephemeral
bagging nodes. This already traverses a path instead of rebuilding a complete
endpoint tree for that task. It is a stateful proof-generation routine, not
the detached canonical verifier measured here. This inspection does not
establish an absence of other implementations or algorithms.
[Pinned primitives/proof.clj](https://github.com/w3f/merkle-mountain-belt-clj/blob/6ddec92b79f86540e37e22773f4a8981b8f62613/src/primitives/proof.clj).

The Rust `main.rs` in that checkout processes proof-size CSV statistics.
It is not a native cryptographic verifier comparator. We have not substituted
its runtime for a security-equivalent benchmark.
[Pinned main.rs](https://github.com/w3f/merkle-mountain-belt-clj/blob/6ddec92b79f86540e37e22773f4a8981b8f62613/src/main.rs).

The local contribution still requiring broader novelty review is the exact
query-local path derivation for the range-preserving nested topology, including
the far-boundary exception and its charged selection cost. Its measured speedup
is against our own reconstructed canonical client. A faster implementation of
that client alone does not fulfill the general-log research objective.

Two separate algorithmic obligations remain: derive historical consistency
structure without endpoint-wide reconstruction, and obtain historical opaque
sibling hashes without rebuilding absent bagging nodes. Solving the first
cannot be counted as solving the second.
