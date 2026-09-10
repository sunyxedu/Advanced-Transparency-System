# Code-based commitments: static speed and dynamic update costs

Research date: 2026-09-09. This study examines linear codes, polynomial commitments, and accumulation as possible replacements for the algebraic log's expensive group operations. It establishes a scoped update-density argument, adds finite Rust algebra checks, and reproduces an upstream WHIR benchmark. **It does not establish a new transparency-log construction or a SOTA improvement.** Arbitrary positions and historical endpoints remain requirements.

## What the newer constructions supply

These sources concern stronger algebraic statements than a single log lookup. Their reported static costs should not be interpreted as append costs.

| Construction | Relevant result and scope of this review |
|---|---|
| [WHIR](https://github.com/WizardOfMenlo/whir) | A hash-based polynomial commitment. The authors' Rust implementation was read and benchmarked at a pinned revision, including commitment layout, decoding configuration, and timed regions. This is an implementation review and performance reproduction, not an independent audit of the full security proof. |
| [Ligerito](https://eprint.iacr.org/2025/1187.pdf) | Uses column encoding, row commitments, and partial sumcheck. The introduction and Sections 2–4 were read. The paper reports proof size approximately log² N / log log N over a sufficiently large field; it does not present that as a dynamic log update bound. |
| [TensorSwitch](https://eprint.iacr.org/2025/2065) | The June 2026 abstract reports an interactive oracle PCS with O(lambda log N) verification and O(log log N) proof oracles. The latter counts oracles, not transmitted bytes after commitment compilation. Linear-time encoding options are relevant to prover cost. Only the abstract and revision metadata were accessible in this review. |
| [Arc](https://eprint.iacr.org/2024/1731) | Accumulates Reed–Solomon proximity claims with unbounded accumulation depth, and applies this to computation claims. Abstract reviewed; the complete reduction and implementation were not independently checked. |
| [WARP](https://eprint.iacr.org/2025/753) | The June 2026 revision's abstract reports linear prover time, logarithmic verifier time, and unbounded accumulation depth in the random oracle model. This does not specify constant-time append for a growing authenticated vector. Abstract reviewed; no implementation benchmark here. |

The last two systems could help prove a sequence of state transitions. A transition accumulator alone does not provide an arbitrary old record's opening, a proof between any two historical checkpoints, or complete key-history queries. The state representation, witness access, final decision procedure, and retained history would all need to be counted in such an adaptation.

## A density lemma for explicit codewords

Let E: F^k -> F^M be an injective linear encoder whose image has minimum Hamming distance d. For every message v, index i, and nonzero delta in F,

```text
E(v + delta e_i) - E(v) = delta E(e_i).
```

The right-hand side is a nonzero codeword, so it has at least d nonzero coordinates. Consequently every nonzero single-coordinate update changes at least d encoded coordinates. More generally, the same conclusion holds for any nonzero message difference.

This is an elementary consequence of minimum distance, not a new coding-theory theorem. Every column of a generator matrix has weight at least d. A fast encoder may factor that matrix into inexpensive steps; doing so does not make its final codewords differ in fewer positions.

If an implementation explicitly maintains every encoded scalar in an array, it must change at least d array entries after this update. For constant relative distance and constant rate this is Omega(k) scalar writes. This statement concerns that materialized representation. It does not lower-bound lazy representations, oracle access, arbitrary commitment primitives, or all dynamic PCSes.

If disjoint Merkle leaf payloads each contain at most b encoded scalars, at least ceil(d/b) leaf payloads change. An implementation that hashes each affected payload afresh must include those reads and hashes in its update cost. This is an accounting statement about that algorithm, not a general lower bound for hash functions with auxiliary state.

## Interleaving requires a row metric

A common layout encodes a matrix X in F^(r x s) column by column. For a generator matrix G in F^(M x r), the encoded matrix is Y=GX. Updating one input cell gives

```text
X' - X = delta e_i e_j^T,
Y' - Y = delta (G e_i) e_j^T.
```

At least d rows change, and at least d scalar cells change. The flattened output has Ms cells: its relative distance is d/(Ms), not d/M. Confusing these two metrics would overstate the update argument by a factor of s.

With one encoded row per Merkle leaf, at least d leaf payloads change. For a balanced matrix with r and s both Theta(sqrt N), constant code rate and relative distance imply Omega(sqrt N) changed rows. They do **not** imply Omega(N) changed scalar cells. If the implementation rehashes each complete row as a flat payload, however, it reads Omega(d s)=Omega(N) scalar encodings. A nested or incrementally maintained row commitment would require its own cost and proof analysis.

For fixed interleaving width s, the row count is Theta(N), and the dirty-row bound is linear in N. The pinned WHIR configuration uses s=16 and inverse rate 2. Its initial matrix has M=N/8 rows and 16 columns. The commitment path materializes the Reed–Solomon matrix and commits its rows. See the pinned [IRS commitment](https://github.com/WizardOfMenlo/whir/blob/c03a4a512bd904562a22e14bc7b3064392448b99/src/protocols/irs_commit.rs), [coefficient segments](https://github.com/WizardOfMenlo/whir/blob/c03a4a512bd904562a22e14bc7b3064392448b99/src/algebra/ntt/mod.rs), and [row commitment](https://github.com/WizardOfMenlo/whir/blob/c03a4a512bd904562a22e14bc7b3064392448b99/src/protocols/matrix_commit.rs).

For a single changed coefficient in this unmasked source-vector layout, an even simpler calculation applies: the changed polynomial is delta X^j. Every evaluation point in the selected [NTT encoder](https://github.com/WizardOfMenlo/whir/blob/c03a4a512bd904562a22e14bc7b3064392448b99/src/algebra/ntt/cooley_tukey.rs) is a nonzero root of unity. Thus all M evaluations of that polynomial change, and all M row payloads change. This is an inference from the encoding equations and inspected layout; the benchmark itself does not execute a dynamic update. It is specific to a single coefficient and does not claim that every multi-coefficient change affects every row.

Padding a fixed-capacity vector with zeros does not avoid this issue: filling a nonzero previously empty slot is exactly such a change. A log would additionally have to bind its length and encode arbitrary records securely. The static scalar-vector benchmark implements neither task.

## Can completed blocks avoid the density cost?

Immutability avoids repeated updates to a codeword. It introduces a different accounting question: what does each completed block encode?

Consider an explicit strategy that re-encodes **all raw record scalars** in every completed block at capacities C_1,...,C_h, where each capacity divides the next. At a final occupancy n divisible by C_h, level l completes n/C_l blocks. If encoding and retaining a block cost Theta(C_l), that level consumes Theta(n) work and retained codeword cells. Retaining every such block at every level gives Theta(nh) work and storage for this strategy. Discarding levels can reduce storage, but the cost of regenerating the required historical witnesses must then be specified.

For dyadic capacities and Theta(C log C) FFT encoding, the total encoding work is

```text
sum_(l=1)^h (n / 2^l) Theta(2^l l)
  = Theta(n h^2),  where h = log2 n.
```

Double-exponential capacities reduce the number of levels. They give Theta(n log log n) work for a linear encoder and Theta(n log n) work for an FFT encoder in this whole-record strategy, since the sum of the logarithms of those capacities is Theta(log n).

These are not bounds against every forest construction. Encoding **child digests** instead of all underlying records can avoid those repeated full-record passes, as in the existing completed-child research. It then becomes necessary to authenticate the chain of local child openings. A short hierarchy does not make those openings free.

For example, suppose a hierarchy has power-of-two local widths B_1,...,B_h with product N. If a standalone proof includes one full balanced binary Merkle authentication path at every level, with no cross-level aggregation, its path lengths sum to

```text
sum_l log2 B_l = log2 N.
```

Reducing h alone does not improve that sum. This observation only covers the stated independent-path construction. A richer PCS or an aggregated proof changes the hypotheses and needs a separate analysis of proof bytes, verifier work, and prover access to old blocks.

## Security and finite checks

Code distance is a deterministic algebraic property. It does not by itself bind a public digest or make a noninteractive proof sound. A compiled PCS also needs its commitment assumption, transcript and Fiat–Shamir analysis, field and code parameters, sampling bounds, and consistency checks between the committed word and the claimed polynomial. The chosen statement must bind the log size, position, and record encoding.

The distinction between proved and conjectured decoding regimes matters. Fenzi and Sanso's [April 2026 abstract](https://eprint.iacr.org/2025/2197) warns that optimistic list-size and distance-preservation assumptions over small base fields can give unsound parameter estimates. This motivates reporting the selected regime explicitly; it does not establish a flaw in the WHIR configuration measured here. No vulnerability reproduction was performed.

[Three Rust tests](../tests/code_update_density.rs) independently check the algebra in the tiny field F_17. They enumerate every nonzero polynomial of degree below k for k=1,2,3 and verify the exact minimum Reed–Solomon distance. They then re-encode every nonzero single-slot update for k through 8 in a systematic layout, and every single-cell update across several matrix widths. The matrix checks distinguish changed rows from total scalar cells. These finite checks support the formulas and catch metric mistakes; they are neither cryptographic parameter choices nor security proofs for a PCS.

After this addition, all 47 all-feature tests pass. Formatting and Clippy pass, and the three new tests also pass on Rust 1.85. The third-party benchmark's recorded source and binary fingerprints were checked again after documentation. These checks do not change the conditional security scope above.

```sh
cargo test --locked --test code_update_density
```

## Experimental result and decision

The [static WHIR screen](GENERAL_LOG_BENCHMARKS.md#third-party-whir-static-screen) contains 18 fresh-process samples at three sizes, with 100 verification repetitions per proof. At N=1,048,576, median commitment-plus-opening is about 0.59 seconds in both selected decoding regimes. Median transcript-plus-hints sizes are 214,744 bytes with Johnson decoding and 431,840 bytes with unique decoding. Every measured proof verifies. These are static field-vector measurements, not CT append latencies or retained historical state.

The direct materialized-codeword substitution is therefore not a suitable route to a constant-cost append backend. That conclusion combines the layout argument with a faithfully scoped static experiment; it does not reject all code-based approaches. No WHIR, Ligerito, TensorSwitch, Arc, or WARP protocol has been added to the ATS library, and the core Rust verifier remains unchanged by this study.

A subsequent candidate must explain how its authenticated state changes after one general record append, how it opens any old position and proves any historical prefix pair, and what history or parameters make those queries cheap. It must then prove those exact interfaces under explicit assumptions and measure them. Linear static proving or unbounded accumulation depth alone does not discharge those obligations.
