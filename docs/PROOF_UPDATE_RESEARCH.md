# Invalidated proofs, shared state, and newer commitment results

Research recorded: 2026-09-10. Diagnostic executed: 2026-09-09. **No new SOTA log or new cryptographic security reduction is established here.** This study separates a proof-update lower bound from server maintenance costs and checks two recent constructions against the general-log objective.

## Scope of the update-frequency theorem

Abusalah et al. study deterministic additive accumulators, with randomness in setup. Let lambda be the security parameter, n the set size, and m the capacity, with n and m polynomially bounded. Their parameters are: chi, minimum universe size; mu, expected old proofs rejected after a random addition to a random n-element set; kappa, maximum reachable digest count at size n+1; and eta, success probability of their specified random-guess adversary. Theorems 1 and 2 give:

```text
kappa * eta <= poly(lambda), chi = Omega(kappa)
    => mu = n - negl(lambda).

kappa * eta = poly(lambda), kappa = 2^O(lambda),
chi = 2^omega(log lambda), n = Omega(lambda)
    => mu = n - o(n).
```

Reachable digests need not fill the encoded digest space. Negligible soundness error alone does not establish the product condition. Their VC corollaries average over random vectors and random updated positions; this is not automatically the distribution of appending at the last position. Remark 4 explicitly excludes the minimum proof-update information from the study. See [the paper, Definitions 2–5, Theorems 1–2, and Section 4](https://openresearch.surrey.ac.uk/esploro/outputs/conferenceProceeding/Lower-Bounding-Update-Frequency-in-Short/991129195402346). The definitions, statements, proof strategy, and corollaries were inspected; a complete proof audit was not performed.

## Why invalidation does not count server writes

The following distinction is our analysis, rather than an additional theorem attributed to that paper. A detached proof is an output of a query algorithm. Many outputs may depend on the same stored object. Changing that object need not entail storing and rewriting every affected output.

| Quantity | What must be counted |
|---|---|
| Old proof invalidation | Previously issued transcripts rejected at the new checkpoint |
| Stored state maintenance | Changed or appended archive objects and manager metadata |
| Current proof generation | Reads and computation needed to produce a fresh transcript |
| Historical proof service | State and work needed for arbitrary earlier checkpoints |

There is also an elementary formal separation. Take any commitment scheme with digest C and proof pi. Define its tagged proof as (C, pi), and accept it against digest D only when C=D and the original verifier accepts pi against D. This wrapper preserves completeness and binding: conflicting accepted tagged openings immediately give conflicting openings for the original scheme. It leaves the commitment and its update algorithm unchanged. Whenever a digest changes, every old tagged proof is rejected. The wrapper does not require a server to store the tagged proof for every position.

Thus maximal transcript invalidation alone supplies no lower bound on server maintenance beyond whatever other hypotheses are imposed. The wrapper is an explanatory construction, not an optimization. If an application explicitly requires all fresh standalone proofs to be materialized after every update, that requirement has its own output and rewrite costs. A server generating proofs on demand must instead account for query work and shared state. Neither model can silently replace the other in a comparison.

## A Rust diagnostic using the published belt reference

The [diagnostic source](../examples/proof_reuse.rs) exercises the existing [published-belt reference](BELT_REFERENCE.md). It introduces no commitment, hash, verifier, or archive changes. For each old size from 1 through 256, it collects an inclusion proof for every old position, appends one record, and checks:

1. Each old proof remains accepted at its original historical checkpoint.
2. Each old proof is rejected at the new checkpoint.
3. A freshly generated proof is accepted at the new checkpoint and has a changed sibling transcript.
4. The old-to-new consistency proof is accepted.

All 32,896 position/checkpoint pairs passed all four inclusion checks; all 256 consistency checks passed. The append counters cover root maintenance but exclude leaf hashing. Each append added one or two archive hashes and performed at most five internal hashes.

| Old size | Old proofs invalid at new checkpoint | Internal hashes during append | Newly archived hashes | Total archive hashes after append |
|---:|---:|---:|---:|---:|
| 1 | 1 | 1 | 2 | 3 |
| 16 | 16 | 3 | 2 | 30 |
| 64 | 64 | 3 | 2 | 124 |
| 128 | 128 | 3 | 2 | 251 |
| 255 | 255 | 2 | 2 | 504 |
| 256 | 256 | 3 | 2 | 506 |

These are deterministic conformance and operation-count results. They do not estimate mu, establish the lower-bound hypotheses for this implementation, or measure latency. Newly archived hash counts are not total memory traffic: manager metadata, allocation, records, and the diagnostic's temporary proof vectors are separate. Existing historical-query costs remain those in [the general-query measurements](GENERAL_LOG_BENCHMARKS.md#published-belt-historical-queries).

Run:

```sh
cargo run --locked --release --example proof_reuse
```

The [retained artifact](../benchmarks/proof-invalidation-2026-09-09.json) contains every row, exact checks, environment, command, and source/build hashes. The release execution, Rust 1.85 compilation, and all-target/all-feature Clippy with warnings denied passed. This checks the implementation's behavior on the fixtures; it is not a machine-checked security proof.

## Rarus: constant verification still has a concrete cost

[Rarus, Sections 2, 5, and 6](https://www.usenix.org/system/files/usenixsecurity26-yang-xinyang.pdf), is a finite-field polynomial-VC range argument using KZG and bivariate commitments. For ell values of N bits, the authors report O(N ell / log(N ell)) group work plus O(N ell) field work, and constant asymptotic proof and verification costs. Their concrete BN254 proof is 20 G1 elements plus 29 field elements, or 1,568 bytes. Verification uses 35 pairing operations and takes approximately 0.02 seconds in their single-threaded C++/mcl experiment on a Xeon Platinum 8460Y+ with 192 GB RAM.

The interface and cost sections were inspected, including the displayed concrete-cost page. The implementation was neither ported nor reproduced, and the full security proof was not audited.

Our assessment: this does not directly authenticate the large exact integer/rational inequalities required by [the coefficient-window interface](COEFFICIENT_WINDOWS.md). A sound representation and commitment-linkage argument would be needed. The authors' measurements also do not establish a latency improvement over ATS; hardware and statements differ. Constant asymptotic verification is insufficient evidence for adopting this backend.

## HLE-DVC: sharing lowers storage relative to separate transcripts

[HLE-DVC, Section 5.7 and Tables 4–6](https://www.usenix.org/system/files/usenixsecurity26-gao-rui.pdf), uses M workers for N vector entries. Single proofs contain log2(M)+1 G1 elements, while shared proof state occupies N+M G1 elements. At N=2^30 and M=256, a proof is 432 bytes. With 48-byte G1 encodings, the shared proof state is exactly 51,539,619,840 bytes, approximately 51.5 decimal GB or 48 GiB. This matches Table 4; the adjacent prose's 5.1 GB is inconsistent with both the formula and table. Setup, records, and other state are additional.

The paper reports 5 ms verification, 17,515 seconds to generate all proofs, and 648 seconds to update all proofs at those parameters. Its stated implementation uses Go/mcl and BLS12-381 on Tencent cloud hardware. The sharing analysis and experimental sections were inspected, including the rendered storage table; no implementation reproduction or full reduction audit was performed.

Our assessment: this is a useful example of shared proof components. These costs do not supply a general CT append algorithm, arbitrary historical-prefix service, or a matched improvement over the Rust hash references. Per-worker savings must not be reported as whole-system storage savings without counting all workers and setup material.

## Consequence for the design search

The update-frequency result does not justify abandoning shared historical representations. It also does not give one. A qualifying construction must still specify how a short proof is generated from that shared state, how old checkpoints remain accessible, and how inclusion and consistency refer to the same extracted log.

The next candidate should therefore be evaluated as a complete representation and protocol. Its mathematical analysis must include parameter growth and historical state, and its measurements must include append with root publication and arbitrary historical queries. Faster witness arithmetic, more sharing, or constant pairing counts are useful components only when the remaining costs and security obligations also meet that comparison. The general-log objective remains open.
