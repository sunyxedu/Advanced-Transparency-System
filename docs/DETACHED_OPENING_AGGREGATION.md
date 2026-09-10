# Detached cached KZG aggregation: a conditional random-oracle argument

Research date: 2026-09-10. This follows the [public-coin cached-opening study](CACHED_OPENING_AGGREGATION.md). It supplies an explicit classical random-oracle argument with algebraic representations at hash queries, implements detached verification in Rust, and measures the complete local transcript calculation. The proof object is 96 bytes; verification still reads every opening statement.

**This is an isolated primitive experiment, not a new general transparency log or an established SOTA result.** Its assumptions are stronger than the ATS library's existing disagreement argument. The public-seed setup used for measurements reveals the trapdoor and is unsuitable for deployment. Neither a random-oracle theorem nor passing tests establishes unconditional security of SHA-256, the curve implementation, or a deployed service.

## Why an additional argument is necessary

Replacing two verifier challenges with hashes changes the adversary's opportunities: it can query multiple transcripts, revisit a first message, and query later-stage inputs before earlier-stage inputs. The interactive bound cannot simply be copied.

Attema, Fehr and Klooß's [multi-round Fiat–Shamir paper](https://link.springer.com/article/10.1007/s00145-023-09478-y) explains the generic dependence on the number of oracle queries and proves tighter results for special-sound protocols. Its discussion of differing challenge sets also cautions that a map from random bytes to field elements need not preserve uniformity. The abstract, introductory results and selected Section 6 material were reviewed here. This note does not establish that the cached protocol meets their special-soundness hypotheses or invoke their theorem as a substitute for that work.

The official [Halo2 protocol description](https://zcash.github.io/halo2/design/protocol.html) uses state-restoration soundness to account for transcript branching and algebraic representations to support online extraction. Its soundness and knowledge-soundness definitions provide useful context. The proof below is a direct bad-event argument for this particular equation, with its own explicit model; it does not inherit Halo2's security result.

## Fixed statement and exact byte transcript

Use the pairing setup and polynomial notation from the previous study. The G1 powers run through degree M, with M >= 1, and G2 supplies the generator and its hidden-tau multiple. The ordered batch has 1 <= k <= K claims `(C_i,z_i,y_i)`, with at most U distinct points and U < p. Each commitment has a registered polynomial f_i of degree at most M.

The Rust experiment fixes BLS12-381, K=64, and the following injective encoding. Compressed points and field scalars must decode canonically with validation. Integers use little-endian encoding.

| Component | Encoding |
|---|---|
| Protocol domain | Literal bytes `ATS-CACHED-KZG-FS-v1` followed by one zero byte |
| Stage | One byte: 0 for r, 1 for t |
| Verifier key | M as u32, then G1 generator (48 bytes), G2 generator (96), tau-G2 (96): 244 bytes |
| Application context | Exactly 32 bytes, supplied by the verifier |
| Statement | k as u32, then each C_i (48), z_i (32), y_i (32), in order: `4+112k` bytes |
| Extra stage-1 input | Canonical r (32 bytes), then D (48 bytes) |
| Candidate counter | u32, from 0 through 255 |

All lengths are fixed or determined by k; extra bytes are rejected. No digest of the statement replaces the statement in this encoding. The verifier key is an already pinned input, not a key accepted from the proof. Its encoding binds the degree and evaluation key; it does not authenticate a complete powers ceremony or establish that nobody knows tau. The application must give the context its intended meaning and authenticate its checkpoints separately.

For each stage, hash the concatenation with SHA-256. Interpret its 32 output bytes as a canonical little-endian field encoding. Reject outputs at least p, and also reject zero for r or any z_i for t. Use the first accepted counter. If all 256 candidates fail, return failure. There is no modular reduction or reduction bias.

The prover computes

```text
r  = challenge(stage 0, key, context, statement)
D  = sum_i r^i P_i
t  = challenge(stage 1, key, context, statement, r, D)
Pi = sum_i r^i/(t-z_i) P_i.
```

Only D and Pi are the proof. The verifier derives r and t itself and checks

```text
E = sum_i r^i/(t-z_i) (C_i-y_i g1) - D
e(E+t Pi,g2) e(-Pi,tau-g2) = 1.
```

The implementation's verification interface accepts a pinned key, context, statement and proof; it has no caller-supplied challenge arguments. Public r and t are recorded in benchmark evidence solely to reproduce the transcript calculation. They are not extra wire fields.

## Precise model and security statement

Model SHA-256 as one classical random oracle with 256-bit output. Its typed inputs have the encoding above, so the two stages occupy disjoint domains. Invalid encodings cannot become inputs to an accepted transcript.

The additional algebraic premise applies **when group encodings occur in hash queries**, not only when the adversary eventually outputs a proof. Before receiving the answer to a fresh, well-formed protocol hash query, the adversary registers degree-at-most-M coefficient representations for each G1 commitment in it and for D if present. It also registers the final Pi representation before verification. All supplied auxiliary G1 encodings have known representations within the same bound. Previously registered encodings keep their representations.

This is an explicit query-algebraic model. A conventional algebraic model that supplies representations only for final output messages does not by itself give this timing premise. Arbitrary auxiliary encodings, hash-to-G1 interfaces, extra powers, different setups and quantum queries require separate analysis.

Let Q_r and Q_t bound the adversary's distinct, well-formed raw oracle inputs for each stage under the fixed pinned key. These counts include counter probes, abandoned transcripts and inputs queried out of protocol order. The final verification adds at most 256 raw queries to each stage. Under power-SRS secret-recovery hardness for the specified setup distribution, the probability of accepting an output containing an invalid registered opening is at most

```text
Adv_power-recovery(B)
  + ((Q_r+256)(K-1) + (Q_t+256)(M+U)) / 2^256.
```

The bound may of course be capped at one. B runs the adversary and final verifier, maintains the representation/oracle tables and performs expected polynomial-time field-root finding when indicated below. This is a reduction to secret recovery, not a standard-model evaluation-binding reduction. It is not a knowledge-soundness theorem for arbitrary polynomial commitments or a complete ATS log-game theorem.

### First-stage events

For a fixed typed stage-0 query, its registered polynomials, points and values are fixed before the oracle's answer. Set

```text
e_i = f_i(z_i)-y_i
q_i(X) = (f_i(X)-f_i(z_i))/(X-z_i)
eta_z(r) = sum_(i:z_i=z) e_i r^i.
```

If an opening is invalid, at least one eta_z is a nonzero polynomial of degree at most k-1. A stage-0 bad event means that the raw answer is an allowed r and every eta_z(r) is zero. There are at most k-1 such r values. Each field element has exactly one accepted 32-byte encoding, so the probability at a fresh raw query is at most `(K-1)/2^256`.

This calculation is for raw oracle outputs, before conditioning on rejection sampling. Each counter is charged separately. Choosing among attempts or complete transcripts is therefore already covered. Repeated oracle inputs return the same value and create no additional independent event. For an admissible class in which every statement has distinct points, this first-stage term is zero.

### Second-stage events

A typed stage-1 input contains its candidate r, D and complete statement. Their registered representations are fixed before its answer even if the matching stage-0 input has never been queried. Let d represent D and let A be the product over the distinct query points. Define

```text
A(X) = product_(distinct z) (X-z)
R(X) = A(X) (d(X)-sum_i r^i q_i(X))
       - sum_z eta_z(r) A(X)/(X-z).
```

When some eta_z(r) is nonzero, `R(z)=-eta_z(r) A'(z)` is nonzero at such a z. Thus R is nonzero regardless of the choice of D, with degree at most M+U. A second-stage bad event means that the raw answer is an allowed t and R(t)=0, in a query whose error buckets do not all vanish. It has probability at most `(M+U)/2^256`.

This argument does not require discovering the matching r oracle answer at the time of a stage-1 query. It uses the r already present in that query. In the final accepted transcript that r must equal the verifier's stage-0 result. If the output is invalid and no first-stage bad event occurred, its buckets cannot all vanish. Guessed r values and out-of-order queries therefore introduce no uncounted challenge opportunity.

### Acceptance outside these events recovers tau

Let b represent the final Pi. Outside the preceding events, the final output has R(t) != 0. The polynomial

```text
S(X) = sum_i r^i/(t-z_i) (f_i(X)-y_i)
       - d(X) - (X-t)b(X)
```

has degree at most M+1 and satisfies `S(t)=-R(t)/A(t) != 0`. Acceptance of the pairing equation nevertheless implies S(tau)=0. The reduction knows S, finds its field roots and identifies tau by comparing each candidate multiple of the G1 generator with the public tau-G1 point.

If the adversary instead provides two different valid polynomial representations of one previously registered encoding, their nonzero difference already vanishes at tau. The same recovery procedure applies. Thus a change of representation cannot evade the timing conditions without supplying a secret-recovery instance.

Union-bound the first- and second-stage events over every distinct query, including queries first made during final verification. Every accepted invalid output outside that union supplies the recovery reduction. No forking lemma or rewinding of the adversary is used. Adaptive choice of statement, context, point set and D is allowed within the stated bounds and registration rules.

### Rejection cap and concrete interpretation

For one fixed honest transcript, the probability that a stage exhausts its cap is `(1-s/2^256)^256`, where s is the size of its accepted field subset. Under the random-oracle model the two-stage failure probability is at most

```text
2 (1 - (p-max(1,U))/2^256)^256.
```

For the BLS12-381 scalar modulus and U=64, this is less than 2^-221.7. Expected first-stage attempts before an unbounded success would be approximately 2.2083. A deliberately selected statement with an exhausting transcript simply causes rejection; the honest-transcript bound is not a denial-of-service guarantee for adversarially chosen inputs.

For illustration, Q_r=Q_t=2^64, K=U=64 and M=256 give a statistical term below 2^-183.4. This number excludes the computational recovery advantage and is **not** a claim of 183-bit security for BLS12-381. SHA-256 is a concrete algorithm, not an actual random oracle; the model assumption remains material.

## Rust checks and measurements

The [detached example](../benchmarks/recursive-compiler/examples/detached_openings.rs) reuses the arithmetic of the earlier experiment in an isolated file, preserving that earlier source and evidence. It adds no dependency and is not exposed through the ATS library. The cached prover accepts only the pinned verifier key, statement, context and cached witnesses; it cannot read polynomial coefficients or setup powers. An independent coefficient path reconstructs both messages using synthetic division.

Three processes, fixture seeds 2300–2302, cover degrees 32 and 256, batch sizes 1, 8 and 64, and three application contexts per case. All 54 detached proofs match the coefficient path byte for byte and verify after checked decoding. Their changed-value and changed-context checks reject. The separate ordinary-opening batch comparator uses fresh private OS randomness after the complete batch is fixed.

Three unit tests additionally cover candidate rejection and cap exhaustion; changes to commitments, points, values, order, D, Pi, context, setup key and degree binding; malformed/trailing point and scalar encodings; batch bounds and witness-count mismatch; and valid constant polynomials with zero witnesses at repeated points. A valid zero-witness proof can remain valid under multiple contexts: transcript binding is not a blanket non-transferability claim for all valid statements.

An independent Python `hashlib`/integer check reconstructed both challenges from all 54 raw byte transcripts, including all rejected candidates. It matched 108 field values and their counters, requiring 252 candidate hashes in total, with between 1 and 13 attempts per challenge. That check validates transcript encoding and scalar rejection separately from arkworks; it does not independently check pairings.

The following are medians of nine rounds across three sequential processes, in milliseconds. Both prover paths include claim decoding, transcript hashing, group arithmetic and proof encoding. Both verifier paths include checked statement/proof decoding; the detached path includes both challenge derivations, and the ordinary path includes its private batching coins. The key's prepared pairing data is already available.

| Degree M | Claims k | Cached detached prover | Coefficient detached prover | Detached verifier | Separate-opening batch verifier |
|---:|---:|---:|---:|---:|---:|
| 32 | 1 | 0.211 | 2.001 | 1.053 | 1.124 |
| 32 | 8 | 1.120 | 2.334 | 1.564 | 2.463 |
| 32 | 64 | 6.019 | 4.862 | 5.215 | 10.680 |
| 256 | 1 | 0.203 | 8.314 | 0.996 | 1.071 |
| 256 | 8 | 1.069 | 8.588 | 1.521 | 2.348 |
| 256 | 64 | 6.163 | 12.566 | 5.357 | 11.127 |

The coefficient path wins at degree 32 with 64 claims. For a single claim the original cached ordinary opening already works without aggregation. These measurements compare local implementations of the same relation, not an optimized external PCS library or a SOTA transparency service. They must not be combined with the preceding experiment's prover timings: that earlier timing excluded claim decoding and proof serialization.

The two-point proof is 96 bytes, replacing the interactive experiment's 96 prover bytes plus 64 verifier challenge bytes. The complete statement still occupies `4+112k` bytes; the context is another 32 bytes unless already shared. Separate witnesses occupy 48k bytes. The verifier key encoding is 244 bytes, while the prover's power/G2 payload is `48(M+1)+192` bytes before context and degree metadata. The cache retains 48k group bytes; the independent control retains `32(M+1)k` scalar bytes. These are encoded payloads, not heap-size estimates.

Setup and initial commitment/witness-cache creation are recorded separately in the [evidence artifact](../benchmarks/detached-openings-2026-09-10.json). Setup ranged from 3.33 to 8.15 ms at degree 32 and from 24.82 to 25.80 ms at degree 256. Creating the 64-claim fixture and witness cache took 130.15–141.48 ms and 554.54–581.68 ms respectively. There is one setup per degree per process; its repeated value in the three case records must not be added three times.

Whole-process maximum resident sets range from 4,669,440 to 4,751,360 bytes and include both methods and their fixtures. The manifest disables arkworks parallel features; the host is Apple M4 Pro with Rust 1.98.1. Serialization of the input statement, setup, key preparation, networking, root/path authentication and all historical maintenance are outside query timings. No speedup for these omitted components is inferred.

## Consequences and remaining obligations

This closes one narrowly specified research gap: the cached ordinary-opening equation now has a detached implementation and a direct conditional argument that counts raw transcript queries. It does not remove the stronger algebraic premises, authenticate an arbitrary log path, reduce intermediate commitment count, or give a smaller historical cache.

The [higher-degree divisor analysis](DIVISOR_AGGREGATION.md) derives the corresponding prefix equation and checks why it needs additional work. A full ATS construction still needs a joint security argument under its actual two-source setup and byte-to-field assumptions, arbitrary historical inclusion and consistency, complete append/archive accounting, and matched measurements against general-log references. The SOTA objective and the requested complete security assurance remain unmet.

The later [Newton-cache experiment](NEWTON_PREFIX_AGGREGATION.md) constructs the prefix equation's messages from the existing coherent historical quotient triangle. It avoids a separate shifted-witness archive but retains linear work in the old prefix lengths. That experiment uses public verifier coins and is not the detached ordinary-opening format specified here.
