# Concrete costs of a recursive proof compiler

Research date: 2026-09-10. The [interval-certificate proposal](RECURSIVE_HISTORY_RESEARCH.md) parameterizes its costs by a recursive prover P and verifier V. This Rust experiment replaces some of those unknown costs with concrete measurements. It synthesizes complete Groth16 verifier gadgets in both directions of a curve cycle and generates actual proofs of the log's SHA-256 leaf relation. It does **not** implement the full PCD compiler, its key/message binding or historical proof service. The results do not establish a SOTA improvement.

## Sources, setup and measured interfaces

The [standalone crate](../benchmarks/recursive-compiler/README.md) pins arkworks 0.5 and Rust 1.85-compatible dependencies. The Groth16 [verifier gadget source](https://github.com/arkworks-rs/groth16/blob/9ba21ceab723d6b515a813e17846a0c0ec830c0d/src/constraints.rs) distinguishes ordinary and prepared verifying keys and exposes checked allocations. The [generator](https://github.com/arkworks-rs/groth16/blob/9ba21ceab723d6b515a813e17846a0c0ec830c0d/src/generator.rs) sizes its QAP domain using constraints plus instance variables. The pinned [general-domain implementation](https://github.com/arkworks-rs/algebra/blob/7ad88c46e859a94ab8e0b19fd8a217c3dc472f1c/poly/src/domain/general.rs) can fall back from radix two to mixed radix. These crate sources and their local version metadata were inspected; the evidence artifact fingerprints the exact files.

The [MNT6-753 documentation](https://docs.rs/ark-mnt6-753/0.5.0/ark_mnt6_753/) describes its cycle with MNT4-753: each curve's base field is the other's scalar field. This enables native pairing-verifier constraints over the other curve's scalar field. It does not independently certify a concrete security level or the security of a recursive composition. The experiment uses checked proof and key allocations and keeps complete final pairing checks. It does not reproduce the older prototype's unchecked key-allocation optimization.

For each curve, generate an honest Groth16 fixture with one 256-bit public input. The fixture proves a multiplication relation; it is used to exercise the actual verifier, not as a substitute for the log relation. Measure these circuits separately:

- One proof with an already prepared, constant verifying key.
- One proof with a witness verifying key, prepared in the circuit.
- Two proofs with a shared witness key, prepared once in the circuit.

Proofs and inputs remain witness variables in these circuits. Subgroup checks use the library's standard `AllocVar` paths. In isolation the witness-key circuits authenticate no application statement: a full compiler must bind that key and each message to its public input and enforce the typed interval predicate. Those omissions are explicit in every output row.

## The field-domain check changes the feasibility assessment

The relevant field orders support a factor of 5 squared in addition to their powers of two. The smaller two-adicity is therefore not the maximum domain size available to the pinned implementation. For that field, the supported mixed-radix family reaches `25 * 2^15 = 819,200` points. It does not provide every intervening domain size; the constructor selects an available size at least as large as the requested QAP domain.

The measured verifier shapes are:

| Verified curve | Key / predecessors | Constraints | QAP domain | Kind |
| --- | --- | ---: | ---: | --- |
| MNT4-753 | Constant prepared / 1 | 77,622 | 81,920 | Mixed radix |
| MNT4-753 | Witness / 1 | 245,931 | 409,600 | Mixed radix |
| MNT4-753 | Shared witness / 2 | 329,594 | 409,600 | Mixed radix |
| MNT6-753 | Constant prepared / 1 | 164,817 | 262,144 | Radix two |
| MNT6-753 | Witness / 1 | 534,075 | 1,048,576 | Radix two |
| MNT6-753 | Shared witness / 2 | 713,393 | 1,048,576 | Radix two |

Each listed request fits a supported domain. In particular, rejecting MNT4-proof verification merely because its constraint field has two-adicity 15 would be incorrect. Conversely, fitting these partial circuits does not prove that the full compiler fits: key binding, message hashing, selection logic and additional public inputs remain to be added. Counting just one pairing operation also misses witness-key preparation and point checks.

## A faithful leaf relation before recursive composition

The [leaf circuit](../benchmarks/recursive-compiler/src/leaf.rs) enforces the exact step of the preceding model:

```text
end = start + 1
after = H_step(context, start, before, value_digest).
```

Context, both counters and both roots occupy eight public field elements. They are encoded using at most 128 bits per chunk. The private digest is 32 bytes. The circuit calls the SHA-256 gadget on the same domain tag, length framing and byte order used by the native model. The external record-to-digest hash is not inside this circuit and its cost is not included in leaf proving.

The integer check matters. Each counter is first constrained to 64 bits. After reversing its big-endian hash bytes for numeric conversion, the circuit enforces the increment in a field larger than 2^128. The difference has absolute value below 2^64+1, so field equality is equivalent to integer equality. A wrap from the largest 64-bit integer to zero cannot satisfy it. Similarly, each public chunk is smaller than the field modulus, so its bit packing is injective. These are mathematical properties of the specified encoding; faithfulness of the library's bit and SHA-256 gadgets is an additional implementation obligation, checked on the retained fixtures rather than formally verified here.

The leaf has 115,291 constraints, 114,363 witness variables and nine instance variables including the constant one, over all three tested fields. BLS12-381 and MNT4-753 use a 131,072-point domain. MNT6-753 uses a 163,840-point mixed-radix domain. There is no recursive predecessor in these leaf measurements.

Real leaf proofs are generated with Groth16 over BLS12-381 and MNT4-753. BLS12-381 is a separate, cheaper leaf-prover control; this experiment does not supply a recursive cycle for it. Setup, proving, proof encoding, verification-key preparation and detached verification are distinct operations. The reported verification timer includes validated compressed proof deserialization and checking with an already prepared key. It excludes network handling and key preparation.

## Evidence and limits

The [retained experiment](../benchmarks/recursive-compiler-2026-09-10.json) runs three fixture seeds, 1900–1902. For each seed there is a constraint process and one real-leaf process per proving curve, with process order rotated. Each leaf process produces three randomized proofs using its own fixture key. Public reproducible seeds make these research keys unsuitable for deployment; no ceremony or secure production setup is claimed. All arithmetic is single-threaded at the arkworks feature level.

On the Apple M4 Pro, macOS 26.6.2 and Rust 1.98.1, the real leaf measurements are:

| Curve | Setup, seconds | Prove, seconds | Verify and decode, ms | Proof bytes | Compressed proving key bytes | Compressed verifying key bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| BLS12-381 | 4.654 | 1.415 | 1.400 | 192 | 33,741,168 | 776 |
| MNT4-753 | 43.552 | 9.913 | 14.263 | 380 | 66,779,348 | 1,528 |

Setup values are medians of three processes; proving and verification values are pooled medians of nine rounds. Per-process medians and every raw round are also retained. No confidence interval or matched complete-log speedup is claimed. Proofs within a process share its fixture key and are not independent setup samples.

Maximum process RSS was 608–615 MiB for the BLS leaf runs, 1,508–1,606 MiB for the MNT4 leaf runs, and 5,474–5,677 MiB for the constraint runs. These peaks include setup/synthesis allocations and temporary data; they are not isolated persistent-key sizes or server archive requirements. The native MNT fixture decider timings likewise concern one already generated multiplication proof, not a historical log proof.

Across the runs, the verifier circuits have the same constraint counts and supported domains. Real leaf proofs verify after checked deserialization. The native fixture verifier also rejects a changed public input. The leaf unit test compares the circuit with native hashing at five counter values and rejects seven inconsistent or overflowing cases. Release tests, Clippy with warnings denied, Rust 1.85 all-target checking and formatting pass. The initial dependency resolution selected two packages requiring Rust 1.89; the lockfile pins compatible versions instead. An unused import was removed before the retained build. The root ATS library, manifest, lockfile and prior relation model are unchanged.

The new evidence answers a narrower implementation question decisively: the displayed certificate-operation bounds cannot be treated as cheap append operations for this Groth16 instantiation. Actual leaf proving already costs seconds, and a complete recursive certificate would add further work. This is an empirical rejection of this implementation path, not a universal lower bound on recursive proving or every future compiler. The fixture circuits also do not instantiate the joint trace-extraction assumption in the conditional log-security theorem.

The hash references already provide amortized constant append work and linear archived authentication state. This compiler path retains linear certificate storage, adds nontrivial keys, and has no demonstrated improvement in complete append or historical query performance. A short final proof and successful circuit checks therefore do not fulfill the general-log time, space, performance or complete-security objective.
