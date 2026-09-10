# Incremental recursive lattice commitment: an arithmetic screen

Research date: 2026-09-09. A Rust implementation now maintains a basic matrix commitment and two recursive commitments using only the changed input cells. In nine processes it passed 180 full-state equality checks across 1,152 replacements. **This is a commitment-maintenance experiment, not a secure log construction or a SOTA result.** The purpose is to measure a concrete alternative to the pairing-based update path without assuming that lattice witnesses must grow with the number of edits.

## Source and security scope

The [RoKoko preprint](https://eprint.iacr.org/2026/575), revised on 2026-09-09, describes committed folding, recursive commitments, and succinct verification for structured relations. Its abstract was available; the full paper was not accessible through the retrieved PDF endpoint. No full-paper security review is claimed.

The source inspection pins [the authors' Rust repository at revision 58da08b](https://github.com/lattice-arguments/rokoko/tree/58da08bdb4489d4ca57f00c90595c3d58484d052). Relevant files include [`commitment.rs`](https://github.com/lattice-arguments/rokoko/blob/58da08bdb4489d4ca57f00c90595c3d58484d052/src/protocol/commitment.rs), [`decomposition.rs`](https://github.com/lattice-arguments/rokoko/blob/58da08bdb4489d4ca57f00c90595c3d58484d052/src/common/decomposition.rs), and [`crs.rs`](https://github.com/lattice-arguments/rokoko/blob/58da08bdb4489d4ca57f00c90595c3d58484d052/src/protocol/crs.rs). The harness uses their commitment functions and ring arithmetic without modifying upstream tracked files. It adds an incremental update procedure locally in [a separate Rust crate](../benchmarks/rokoko-incremental/src/main.rs).

The inspected key generator produces structured tensor rows and their expanded tables. Therefore this experiment cannot simply inherit a statement about a uniformly sampled, unstructured SIS matrix. Choosing dimensions, ranks, norm bounds, or proof configuration requires the actual construction's security analysis. In particular, the harness's matrix shapes and dummy placement prefixes configure commitment computation only; they are not offered as parameters for a sound opening protocol.

The pure Rust arithmetic feature is enabled; optional C++ arithmetic, soft norm checking, calibration, unchecked sumcheck optimization, CRT commitment, and parallel execution are disabled. This says which code was compiled. The benchmark exercises **no** PCS verifier or protocol norm check. It independently asserts a bound on the cached canonical digits as an arithmetic consistency check. Neither feature selection nor that digit check certifies cryptographic security.

## Exact maintenance equation

Write the basic commitment as Y=A M over the upstream ring, with M an H-by-W matrix. If native cell (i,j) changes from x to x', each used basic output row a changes by

```text
Y'[a,j] = Y[a,j] + A[a,i] (x' - x).
```

Other basic output columns remain unchanged. For each recursive layer, write its map as

```text
z = B D(y),
```

where D is the deterministic digit-decomposition and padding map actually used by that layer. Suppose its cached digit vector is D(y). For a changed input coordinate, compute its new canonical digits and update with their difference:

```text
Delta_D = D(y') - D(y),
z' = z + B Delta_D = B D(y').
```

This identity follows from ring linearity of B, not from linearity of D. Updating the cached digit vector to its new canonical value makes the same argument applicable at the next layer. Induction establishes equivalence to fresh recursive commitment computation for every finite replacement history, assuming exact underlying ring arithmetic and the specified indexing. It does not establish injectivity or computational binding of the root.

The implementation follows upstream digit-major row layout: a real row's digit plane k starts at `row * row_len * padded_chunks + k * row_len`. Padding rows and padding planes are retained as actual zeros. They must not be filled by decomposing zero, since the upstream balanced digit map need not send a zero input to an all-zero digit vector. The implementation changes only real input positions and compares padding as part of every full-state check.

If the digit map always returns coefficients in a fixed range, the retained digit vectors stay in that range regardless of the number of replacements. Intermediate modular commitment values are decomposed again, so the next layer has the same property. This is a statement about canonical cached state; it does not bound every witness produced later by a folding proof or establish its sampling distribution.

## Operation and storage accounting

The measured shapes use six basic output rows, then recursive output ranks two and one. Each recursive input is decomposed into eight digits in base 128. One replacement performs:

| Stage | Ring multiplications |
|---|---:|
| Basic matrix commitment | 6 |
| First recursive layer: six changed inputs, eight digits, two outputs | 96 |
| Final recursive layer: two inputs, eight digits, one output | 16 |
| Total | 118 |

There are also eight input-ring decompositions, digit differences, additions, indexing, and allocations. Ring degree is 128 and the fixed modulus is 1,125,899,906,839,937. All of those operations appear in the measured replacement interval. They cannot be treated as free scalar or hash operations. The counts are independent of matrix dimensions **for this fixed arithmetic configuration**; no security theorem permits holding these parameters fixed while capacity grows without limit.

Upstream full recomputation uses six inner products per matrix column, followed by two recursive layers, including zero-padded input cells. Its ring multiplication count in this configuration is

```text
6 H W + 128 W + 16.
```

Let K=max(H,64W,16) and d=log2 K. The key generator retains six expanded rows at each power-of-two dimension from 2 through K, giving 12K-12 ring elements, plus 3d(d+1) structured elements. Basic outputs occupy 8W elements after row padding; recursive digits and outputs occupy 64W+19. Including the native witness matrix gives

```text
retained ring elements = H W + 72 W + 12 K + 7 + 3 d(d+1).
```

The artifact's measured vector lengths agree with this formula for every run. On this build each `RingElement` occupies 1,088 bytes, including its representation tag and alignment. Reported retained payload excludes vector/allocator metadata, validation scratch, and code pages. Peak process RSS is separately reported and includes the reference computation. Neither measure is a general log's authentication archive: this harness retains no historical proof service and encodes no CT records.

The root is one native ring element. Counting that root alone would hide the expanded keys and digit caches, and calling its memory representation a serialized CT checkpoint would be incorrect. No wire-format or proof-size improvement is claimed.

## Measured result

The [artifact](../benchmarks/rokoko-incremental-2026-09-09.json) records nine fresh processes, with 128 replacements per process and three processes per shape. Inputs are bounded native ring elements. The sequence includes first/last cells, repeated edits, exact reversals, zero replacements, and interior cells. Every checked checkpoint compares all basic outputs, all recursive outputs, and every retained digit against a fresh upstream computation using release-enforced assertions. The two computations share upstream arithmetic; equality does not independently validate that arithmetic.

Measurements use Apple M4 Pro, macOS 26.6.2, pinned nightly Rust, native CPU code generation, fat LTO, and the Rust system allocator. They alternate size order across rounds. The table reports the median of each process's sample median; setup, initial commitment, retained payload, and peak RSS are recorded separately in the artifact. Replacement-value generation and reference/norm/equality checks are outside the replacement timer. These are interleaved latency samples, not a sustained-throughput benchmark.

| Native ring cells | Matrix H x W | Incremental replacement | Full recomputation | Key setup | Retained ring payload |
|---|---|---:|---:|---:|---:|
| 256 | 64 x 4 | 44.208 us | 0.378 ms | 1.300 ms | 3.983 MiB |
| 4,096 | 256 x 16 | 45.459 us | 4.180 ms | 4.875 ms | 18.545 MiB |
| 65,536 | 1,024 x 64 | 61.646 us | 59.682 ms | 18.734 ms | 124.274 MiB |

Median peak process RSS is respectively 6.500, 22.797, and 134.750 MiB. These values include the validation process and are not authentication-state measurements.

The larger case still takes longer per replacement despite an unchanged arithmetic count. The experiment does not isolate the cause, so it does not attribute the difference to a specific cache or memory effect. It does show that the full matrix need not be recomputed merely to maintain this root.

## What this does and does not change

This result preserves a useful primitive-level direction: canonically cached recursive commitments can support sparse updates. It is more concrete than inferring update cost from a static prover benchmark. It does not provide a new commitment security proof, and the algebraic update itself is not claimed as a novel cryptographic construction.

A qualifying general log still needs arbitrary historical inclusion and prefix consistency, authenticated lengths and capacity transitions, and a complete accounting of retained history, public parameters, proof generation, verification, and proof bytes. A previous Fiat–Shamir transcript cannot be reused simply because the root was updated by a linear equation. Fast root maintenance alone does not make opening generation incremental.

The following [prefix-functional analysis](PREFIX_FUNCTIONALS.md) specifies the missing all-prefix relation and its exact decomposition into ordinary evaluation queries. It distinguishes a small public mask circuit from an authenticated masked functional, and states the challenge-domain conditions needed over rings. These are additional protocol requirements, not functionality supplied by the measured update harness.

The existing SHA-256 belt reference publishes a root in roughly a microsecond per append on this machine. This screen replaces a different input type and omits required log operations, so it is not an apples-to-apples speed ratio. Even under those exclusions, the measured replacement cost does not supply evidence of a faster log append. The current outcome is an implemented and checked primitive candidate with a substantial remaining protocol and performance gap.
