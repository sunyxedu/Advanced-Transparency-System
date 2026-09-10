# ATS reassessment and mathematical research notes

Research date: 2026-09-09. **The original ATS advantages need a narrower interpretation. This work has not established a new construction with a complete security argument that improves on current systems under the same model.** It provides a Rust baseline and a deliberately restricted mathematical laboratory for further work.

The active objective is general transparency logs, including certificate transparency, without a low-query or recent-entry workload assumption. [GENERAL_LOG_RESEARCH.md](GENERAL_LOG_RESEARCH.md) records the continuing construction analysis, and [SPACE_TIME_RESEARCH.md](SPACE_TIME_RESEARCH.md) examines the stricter time and space requirements. Earlier low-query experiments are not an acceptable completion criterion.

The original source is the local nine-page `Previous Files /ATS/Paper/Advanced_Transparency_System.pdf`, generated on 2024-07-21, SHA-256 `79a94f15a921345eba071877d1d439b97a2429320af2614bbf861a29d0432aa9`. Review covered the text, both construction diagrams, Table I, and appendices. The original code was reviewed at commit `d87e3fb9a90981c367412ba201763a5f2687f57e`. The message's `[Image #1]` marker did not provide a separately accessible image; no additional paper titles were inferred from it.

## 1. Identify the problem before comparing costs

| Functionality | What the verifier must establish |
|---|---|
| Ordered-log inclusion | A record occupies position i in a log of a specified size |
| Ordered-log prefix consistency | An old sequence is a prefix of a new sequence |
| Append-only authenticated dictionary | All recorded values for a key are returned, and old records cannot disappear |
| Mutable transparent registry | A current label/value mapping is authentic, changes are monitorable, and index/version invariants hold |

For the last two, distinguish proving that a value **did not change** from returning **every actual historical change**. A response containing k records must account for reading and transmitting them. Omitting that output cost does not make a complete-history query O(1).

Also align the security parameter λ, actual size n, configured capacity N, updates per epoch b, elapsed epochs E, client state, history retention, privacy, and authorization assumptions. Without these, there is no single meaningful SOTA ranking.

## 2. Revisions needed in the original argument

**Constant append work is not exclusive to chunking.** With completed binary subtrees, n Merkle appends perform exactly `n-popcount(n)` merges. Ordered-log append is already O(1) amortized, with O(log n) proofs. ATS's worst-case constant append claim and Merkle's amortized constant bound are distinct. Preserving the original double-buffered worst-case claim also requires accounting for migration consistency.

Publishing a single digest is another operation. The original `Gossip` scans chunk roots; a Merkle frontier folds its peaks. Both publication frequency and publication work belong in the workload model, rather than comparing only `Append`. See the primary [compact-range documentation](https://github.com/transparency-dev/merkle/blob/main/docs/compact_ranges.md).

**The square-root positional proof is an avoidable tradeoff.** With fixed block size B, the basic ATS membership proof contains at most approximately `B + ceil(n/B) - 2` hashes, minimized around B≈√n. The Rust ordered-log baseline provides O(log n) positional proofs, O(n) storage, and O(1) amortized append. This is an improvement over that restricted ATS baseline using known techniques, not a new result over Merkle² or AAD.

**Sampling is not deterministic consistency verification.** For M positions and r independent uniform samples with replacement, one incorrect position is missed with probability `(1-1/M)^r`. Making that at most `2^-λ` requires approximately `r >= M λ ln 2`. For coverage of all positions, a union bound gives `M exp(-r/M)`, with sufficient condition `r >= M(ln M + λ ln 2)`. The original coupon-collector expectation `M H_M` is not a cryptographic tail bound. It also presumes enough honest, independent sampling.

**About 2 log₂ n address bits are insufficient.** Mapping n random labels to q=2^t addresses gives collision probability approximately `1-exp(-n(n-1)/(2q))`. At t≈2 log₂ n, it approaches a constant rather than a negligible value. Suppressing the birthday upper bound below `2^-λ` needs roughly λ additional bits in this sampling model. A VUF/VRF is not automatically collision-free or an encryption scheme. The rewrite uses full 256-bit addresses with an explicit collision-resistance assumption.

**Migration and cross-structure correspondence must be established.** ATS¹ needs concordance between layouts. ATS² itself discusses checks on intermediate states of the current block. The old ordinary membership verifier reads global `usr[Id]`, and the extension verifier calls the server's `Total_Version`; these routines do not express a detached client's trust boundary. The rewrite receives caller-pinned checkpoints and explicit proofs, and binds map/log updates through full auditing.

**Absolute security language is unsupported.** Fixed-size digests cannot be information-theoretically collision-free. Security requires a game, resource bounds, assumptions, and system conditions. Heuristic reasoning, expected complexity, and shared-state self-tests are not a complete protocol theorem.

## 3. Main comparison points

| Work | Properties and costs checked in this review | Consequence for ATS |
|---|---|---|
| [Merkle², S&P 2021](https://eprint.iacr.org/2021/453) | Original Table I: O(n log n) storage, O(log² n) append, O(log n) auditor proof, polylogarithmic lookup; its model also includes owner monitoring, signature chains, and connectivity | Comparing it directly to position-only ATSBase changes the problem |
| [AAD, CCS 2019](https://eprint.iacr.org/2018/721) | Table I: O(λn) storage, O(λ log³ n) append, O(log² n) lookup, O(log n) append-only proof; theoretical deamortization is distinct from the actual amortized implementation | Its bilinear accumulators already use characteristic polynomials, divisibility, and Bézout relations, with q-SBDH/q-PKE assumptions and setup |
| [VeRSA, CCS 2022](https://eprint.iacr.org/2021/627) | RSA dictionaries and small invariant proofs, combined with IVC or checkpoint auditing; witness generation and maintenance remain substantial | Constant-sized algebraic proofs and client auditing have existing prior art |
| [OPTIKS, USENIX Security 2024](https://www.usenix.org/system/files/usenixsecurity24-len.pdf) | Linear-storage and key-version optimizations; auditing still depends on updates, and long-term storage reduction has time-period monitoring conditions | Reducing O(n log n) storage to O(n) is insufficient as a new contribution |
| [IRONDICT, USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/hafezi) | PCS-based transparent dictionaries; KZH-k has O(kN^(1/k)) opening/verification terms; registration includes O(N) field work, while value updates depend on batch size | Directly addresses the proposed mathematical direction and must be included |

These are summaries in each paper's own model, not a common-model speed comparison. Output length, version count, preprocessing, amortization, and security-parameter terms must be restored when instantiating a workload. The original implementations were not benchmarked here, so there is no measured speedup claim against them.

IRONDICT's prepublication evaluation also uses a 144-core server with approximately 1.1 TB memory, and describes a large SRS on the scale of hundreds of GB. Low client latency is not a statement that all system resources are small. Its unchanged-value checks also differ from returning an entire update history. See [Sections 4–5 and Figure 7](https://www.usenix.org/system/files/conference/usenixsecurity26/sec26_prepub_hafezi.pdf).

## 4. Mathematical tools worth studying

**Linear commitments and on-demand openings.** A commitment `C=sum a_i B_i` allows constant-group-operation single-slot updates. The KZG laboratory implements this, but its O(N)-scale prover and public parameters are counted alongside proof size. See [ALGEBRAIC.md](ALGEBRAIC.md) for the precise statement.

**Aggregation does not make verification free.** [Pointproofs](https://eprint.iacr.org/2020/419) aggregates proofs across commitments into one group element. This does not remove reading the asserted data, generating verification coefficients, or maintaining witnesses. One group element does not imply constant-time complete dictionary queries or auditing.

**Shared proof representations affect maintenance.** [Hyperproofs](https://www.usenix.org/conference/usenixsecurity22/presentation/srinivasan) organizes maintainable proofs in a shared structure and supports aggregation. This differs from explicitly refreshing independently stored witnesses. Setup, public parameters, verifier work, and complete dictionary semantics still require separate accounting.

**Avoiding a trusted setup is a distinct design axis.** [Dory](https://eprint.iacr.org/2020/1274) uses inner-pairing arguments and supports logarithmic communication/verification in the relevant PCS construction. It is a comparison point for avoiding toxic waste, but still relies on computational assumptions. Transparent setup is not synonymous with unconditional or post-quantum security. Replacing the PCS alone does not establish index uniqueness or complete histories.

**Lower bounds constrain promises without ruling out all progress.** [Lower Bounding Update Frequency in Short Accumulators and Vector Commitments](https://eprint.iacr.org/2025/1558) studies how many membership proofs become invalid after updates under particular digest-length and universe-size conditions. It warns against assuming that short digests leave most witnesses unchanged. It does not establish a universal impossibility result for transparency logs or directly rule out shared representations, different client state, or deferred queries.

## 5. More useful research objectives

The objective should be a better cost combination for a specified workload while preserving complete queries and auditability:

```text
Total = n * T_append + q * T_query + E * T_epoch + T_setup.
```

With query rate ρ=q/n and average batch size b=n/E, the long-run per-record cost is approximately

```text
T_append + rho * T_query + T_epoch/b + T_setup/n.
```

Comparing only the first term can reverse the conclusion. Construct a corresponding bandwidth expression as well. One pairing or scalar multiplication is not the same work unit as one hash.

**Objective A: an update-sensitive algebraic invariant prover.** For b new registrations, target `b polylog N` work instead of scanning the full capacity, while retaining short audit proofs. The index relation `I_old(x)(I_new(x)-I_old(x))=0` suggests a zero-check. The unresolved work includes old-polynomial evaluations at challenge points and partially folded domains, and binding a sparse delta to the actual updates. No complete construction here achieves the target bound.

**General-workload requirement: remove dependence on query frequency.** Compare on-demand witnesses, shared witnesses, and layered commitments on their update/query/memory/SRS tradeoffs. Require guarantees for arbitrary positions, historical checkpoints, and query frequency. Include setup, online publication, offline auditors, and capacity growth. A low-query or recent-entry advantage alone is insufficient.

**Objective C: bind history to the index economically.** Two commitments need a proof that they represent the same updates. Hashing both roots together binds two strings; it does not prove correspondence of their contents. The default implementation pays explicit audit costs as a reference. Replacing that verifier requires a complete relation proof and security argument.

These are research objectives, not novelty claims. A candidate needs prior-art checks, formal security experiments and reductions, exact preprocessing and worst-case bounds, and comparisons with original implementations under an aligned model before a SOTA claim is justified.

## 6. Deliverables and remaining limits

Delivered: a Rust ordered log, compressed sparse authenticated map, complete-history and absence proofs, full auditing that binds both roots, detached verifiers, CLI, and local benchmarks. For positional-log semantics, it improves on ATSBase's square-root proof sizes while retaining a known amortized constant-append baseline.

The mathematical laboratory uses actual BLS12-381 KZG operations rather than mock algebra. Its standalone vector has no append-only backend interface; the later hierarchy and completed-child forest separately implement experimental historical inclusion and consistency. Conditional arguments and explicit API boundaries implement the security requirement as far as the evidence supports; tests and standard primitives are not presented as a full-system theorem.

The subsequent [coefficient-basis audit](COEFFICIENT_RESEARCH.md) examines a potentially smaller public parameter representation. Executable counterexamples show why complete-power reuse, incompatible holes across widths, and a shifted prefix divisor make naive integrations insecure. It also accounts for the larger direct verifier table and distinguishes current-proof maintenance in the 2025 Newton-interpolation construction from historical log proofs. No alternative coefficient backend or security theorem is claimed.

Reading depth: the full original ATS manuscript; Merkle²'s model, structure, append/monitoring procedures, and security conditions; AAD's definitions, accumulator construction, and cost analysis; IRONDICT's encoding, index invariant, monitoring, and cost sections; OPTIKS's structure/model and complexity discussion; and VeRSA's registry/auditing framework. Pointproofs, Hyperproofs, Dory, and the update lower bounds were used primarily for research positioning through author/conference sources and relevant definitions. Their full proofs and implementations were not reproduced.

The [integer-argument follow-up](INTEGER_ARGUMENT_REQUIREMENTS.md) records the accessible DewTwo overview and two newer leads, relaxed modular PCS and Aegon. It explicitly marks abstract-only reading and unresolved extraction requirements. Their published claims are not treated as reproduced implementations or established improvements for this repository's general-log workload.
