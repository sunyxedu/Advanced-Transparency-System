# Security definitions, assumptions, and proof boundaries

This repository makes no unconditional security claim. The arguments below are **conditional proof sketches for an abstract protocol**. They are not machine-checked proofs, verification of the Rust program, or an independent cryptographic audit. The default backend and KZG laboratory have separate security statements.

## Why an absolute guarantee is unavailable

Infinitely many possible logs map into finitely many fixed-length digests. By the pigeonhole principle, collisions exist. Such a public digest cannot provide unconditional information-theoretic binding against an adversary with unlimited computation. The relevant goal is negligible failure probability under explicit computational assumptions, attacker resources, parameters, and trust conditions.

Undetectable modification, data availability, agreement between clients, and user authorization are different properties. A transparency mechanism does not automatically provide all of them.

## Default-backend model

Let L be a finite ordered sequence of records with consecutive indices. Define S(L) as the size, ordered-log root, and complete-history map root obtained by the deterministic rules in [PROTOCOL.md](PROTOCOL.md).

The adversary controls the server, supplies arbitrary proofs, withholds responses, and chooses keys and values. Verifiers correctly execute the algorithms and pin the queried key/index and checkpoint. A checkpoint must have been established by a valid audit chain from genesis, or explicitly trusted by the caller. Assume collision resistance of SHA-256, with tags, lengths, and counters encoded as specified. No server-side global array or root-recomputation function is trusted.

Consider these computational failure events:

1. Accepting an incorrect record at a specified position under S(L).
2. Accepting a lookup unequal to the key's complete history in L, including omitted records or false absence; or accepting a latest/suffix-absence answer inconsistent with that history.
3. Starting at correct S(L), accepting a full audit whose final checkpoint differs from S(L || R), where R is the audit's sequence of consecutively indexed new records.
4. Accepting a log consistency proof between commitments to actual sequences L and L', although L is not a prefix of L'.

The fourth statement is conditional on endpoints committing to actual sequences. Opaque subtree hashes alone do not establish availability of the corresponding records. A full dictionary audit carries the new records themselves.

## Lemmas and reduction sketches

**Unique encoding.** The fixed protocol prefix and explicit lengths make `Record::encode` uniquely decodable. Leaves, nodes, empty states, history steps, and checkpoints have specified domains. Record indices and tree paths bind positions.

**Log binding.** For a fixed size, tree shape is unique. If different leaf sequences produce one root, descend through a differing subtree: distinct children producing the same parent yield a SHA-256 collision; a differing record with the same leaf hash also yields a collision. Inclusion verification uses the same determined shape and rejects missing or trailing nodes. Comparing an accepted false path with the actual tree exposes the first differing inputs that merge to the same hash.

**Sparse-map binding.** A fixed 256-bit position determines all left/right choices and empty-node definitions. If an incorrect leaf or an incorrect empty leaf verifies under the actual root, compare the two paths at their first point of convergence to obtain a collision. A key-address alias also violates the key-hash collision-resistance assumption. Internal path compression does not change the authenticated tree.

**History binding and completeness.** A leaf contains a positive count and a chain value; the response must contain exactly that many records. For two different equal-length histories producing one chain, compare the history steps backwards to find differing inputs with the same hash. Different counts are rejected directly. Additional checks enforce key equality, increasing indices, and the checkpoint bound. Combined with map binding, this gives conditional soundness for complete histories and absence.

**Latest and suffix binding.** For a correctly audited checkpoint, map binding fixes the actual history head. A different accepted last record under its chain hash supplies two distinct framed inputs to the final history-step hash with equal output, contradicting collision resistance. The verifier checks the exact key, index bound and canonical first-version predecessor. An absent response uses map binding. Suffix absence follows by checking that the sound latest index is below the caller's start bound, or that the key is absent. This does not establish map/log correspondence or checkpoint freshness; the existing audit premise remains necessary. See [SCENARIOS.md](SCENARIOS.md) for the interface and implementation costs.

**Single-step preservation.** Audit first authenticates the old map leaf. The old count, old chain, and new record uniquely determine the new leaf. Replacing one sparse-tree leaf leaves its authenticated siblings unchanged. Consequently, the accepted update matches the actual single-leaf transition unless map binding fails. The identical encoded record is appended to the log frontier, binding the two state updates.

**Multi-step auditing.** Starting at genesis or trusted S(L), apply the single-step claim inductively. Step indices must match the old size plus their offsets, and the step count must equal the size difference. Comparing both final roots and the size establishes S(L || R), unless a hashing assumption fails. Verification failure does not advance the auditor. Coverage is explicit rather than based on random sampling.

**Prefix consistency.** The old size fixes its prefix's dyadic decomposition. Verification checks the folded root. The new interval's alignment and extent are also fixed by the endpoint sizes. If the actual new tree had a different old prefix while passing the same merge checks, comparing its subtrees with the authenticated old decomposition reduces to log-binding failure.

These sketches explain how an abstract false acceptance would imply a hash collision. They do not prove SHA-256 collision resistance or exact conformance of the implementation to the abstraction. Tests provide finite executable evidence, not those missing proofs.

## Necessary system conditions

- Authenticate the service origin, protocol version, checkpoint, and freshness policy. Verifying a digest in a file does not authenticate the file's source.
- Isolated clients can receive different, individually valid append-only histories. Detecting split views requires gossip or a bulletin board, connectivity, and an honest observer. This repository does not implement that networking layer.
- Authenticate and check every published epoch that the application relies on. A later endpoint alone does not certify other intermediate map roots previously served.
- Append authorization is outside the API. A server can append unauthorized content; signatures and user monitoring must determine whether that content is acceptable.
- Availability, inclusion promises, privacy, access control, crash recovery, and coordination among concurrent writers are outside this implementation.
- Library callers must impose resource limits. The CLI bounds input size, but Rust memory safety and proof-length checks do not establish complete denial-of-service resistance.

## Separate KZG boundary

The standalone `algebraic::Vector` verifies one evaluation of a specified polynomial commitment. Computational binding assumes an appropriate KZG hardness assumption, correct curve/subgroup arithmetic, an authenticated and correctly generated SRS with unknown trapdoor, and collision resistance of the hash-to-field map. There is no post-quantum or hiding claim.

The standalone vector still has only `insecure_test_setup`. The prefix hierarchy additionally accepts validated public powers and derives its tables without secrets; that API does not authenticate ceremony output or establish erasure of a trapdoor. Benchmark seeds are public and reproduce the trapdoor. **These benchmark parameters are for experiments, never deployment.**

There is no global prefix-consistency proof, unique key-to-slot assignment proof, complete-history proof, or cross-epoch auditing protocol in that standalone vector. A KZG opening must not be used as evidence that the entire ATS system is secure.

The newer `algebraic::general_log` candidate implements historical positional inclusion and prefix consistency, using `algebraic::prefix` nodes. Its argument additionally needs strengthened KZG batch-opening binding and correct authentication of the precomputed divisor table. [GENERAL_LOG_RESEARCH.md](GENERAL_LOG_RESEARCH.md) states the composition argument and unresolved requirements. It does not implement complete-key dictionary queries, production setup, capacity expansion, or a CT deployment protocol.

[ALGEBRAIC_SECURITY.md](ALGEBRAIC_SECURITY.md) gives explicit disagreement games, the prefix-to-SBDH algebra, and the auxiliary-parameter simulation argument. Its assumptions remain conditional, and its theorem does not apply to the publicly seeded benchmark parameters.

The optional batched log verifiers use the two-key setup distribution and fresh private verifier randomness described in [AGGREGATION_RESEARCH.md](AGGREGATION_RESEARCH.md). Their additional false-accept bound for an invalid equation batch is 1/p with ideal independent uniform coins, plus the RNG's distinguishing advantage in a pseudorandom instantiation. They retain subgroup and structural checks. A `CryptoRng` trait implementation or a public seed does not by itself satisfy the randomness assumption.

The `algebraic::forest` candidate uses a separate checkpoint encoding for completed-child frontier nodes. Its [frontier and boundary proof argument](FOREST_RESEARCH.md#conditional-security-argument) composes collision-resistant frontier hashing with the same polynomial disagreement assumptions. It retains arbitrary historical endpoints and uses canonical size-derived frontier shapes. Triangular witness storage changes which historical openings are retained; it does not strengthen the cryptographic assumptions or provide availability. The same setup, randomized-verification, and external system conditions apply.

## Evidence and remaining work

Tests cover an independent recursive log definition, all small prefixes, power-of-two boundaries, an independent full-depth sparse tree, reference histories, modified/omitted/reordered records, wrong endpoints and keys, historical checkpoints, empty states, detached verification, and unchanged auditor state after rejection. KZG tests reject incorrect values, positions, commitments, and SRS choices.

Machine-checked reductions, implementation-level formal verification, independent review, and deployment validation remain absent. This is a research and reproduction base, not a product certified as mathematically unbreakable.
