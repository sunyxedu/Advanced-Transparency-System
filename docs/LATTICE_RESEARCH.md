# Lattice commitments: update semantics and complete cost accounting

Research date: 2026-09-09. The purpose of this study is to determine whether lattice commitments can replace expensive pairing operations in a general transparency log. It distinguishes three update mechanisms, proves the elementary accounting statements below, and adds exact Rust algebra checks. **No lattice log backend, new SOTA result, or concrete security certification is established here.** All positions and historical checkpoint pairs remain in scope.

## What was actually inspected

| Primary source | Inspected material and relevant scope |
|---|---|
| [Peikert, Pepin, and Sharp, TCC 2021](https://eprint.iacr.org/2021/1254.pdf) | Technical overview and Sections 3.1–3.3, including the update algorithms and position-binding reduction; tree discussion in Section 3.4. Its base VC uses private setup and fixed integer-linear openings. Public preimage tables are quadratic in local vector width. Its general functional commitment uses an online authority; that additional model is not part of the base VC. |
| [Wee and Wu, EUROCRYPT 2023](https://ntt-research.com/wp-content/uploads/2023/01/Succinct-Vector-Polynomial-and-Functional-Commitments-from-Lattices.pdf) | Abstract, Construction 3.8's parameter discussion, and Remarks 3.17–3.18 on homomorphism and updates. Fresh additive openings incur a norm budget; the paper explicitly parameterizes a bounded number of such operations. These sections were read, not the entire 52-page proof. |
| [de Castro and Peikert, EUROCRYPT 2023](https://eprint.iacr.org/2022/1368.pdf) | Introduction and Sections 4.1–4.2, including bounded-support functions, precomputation, vector commitments, and polynomial commitments. Transparent setup removes an authority requirement. Precomputing basis-function openings still has an explicit size, and support/operation bounds enter the norm analysis. The full reduction was not independently checked. |
| [Cini, Malavolta, Nguyen, and Wee, CRYPTO 2024](https://eprint.iacr.org/2024/281) | Abstract, the commitment/decomposition and folding portions of the authors' [conference slides](https://iacr.org/submit/files/slides/2024/crypto/crypto2024/292/slides.pdf), publisher notes, and the [artifact README](https://artifacts.iacr.org/crypto/2024/a5/readme.html). The full paper download was unavailable. The slide file combines several talks; only its first talk is attributed to these authors. |

The CRYPTO 2024 artifact is a parameter and size estimator. Its README describes parameter search using a BKZ cost estimate and root-Hermite-factor criterion; it does not provide prover/verifier timing measurements. The scalar-polynomial option includes a Fiat–Shamir loss budget for 2^64 oracle queries, whereas the ring-polynomial option omits that loss. Those two settings cannot be treated as an identical noninteractive security target. No estimator output is presented here as measured protocol performance or a proof of concrete hardness.

## Fixed linear witnesses can telescope

Consider a fixed integer matrix R, a bounded state vector x, and an auxiliary vector w=Rx over the integers. Suppose one coordinate changes from x_j to x'_j. Updating by

```text
delta = x'_j - x_j,               an integer difference,
w' = w + R[:,j] delta
```

preserves w'=Rx'. Inductively, after any finite edit history,

```text
w_T = R x_0 + sum_(t=1)^T R(x_t - x_(t-1)) = R x_T.
```

If every current coordinate satisfies |x_j|<=M, each auxiliary coordinate obeys the history-independent bound

```text
|(w_T)_a| <= M sum_j |R_(a,j)|.
```

The bound depends on the current state's allowed range and the matrix, not on T. It applies equally to a long sequence that repeatedly changes a value and returns it to its original value. This is an elementary linear-algebra fact, not a new lattice commitment or a security theorem. It explains why a blanket claim that every lattice update necessarily consumes a fresh norm budget would be incorrect.

The base VC of Peikert–Pepin–Sharp has this relevant structure: its opening at position i is a fixed matrix applied to the other message blocks, and its differential update uses the corresponding matrix column. The verifier checks both the prescribed norm bound and a modular linear relation. Its published security argument also simulates the correlated public preimage matrices; merely satisfying the linear equations does not establish that setup distribution or SIS hardness.

The integer lift matters. Replacing a negative difference by its representative modulo q preserves a modular commitment equation, but it can add q times an integer column to the auxiliary vector. The resulting auxiliary state need not equal the canonical Rx' and may exceed the intended norm bound. Correct modular arithmetic and correct integer-witness maintenance are distinct obligations.

This lemma fixes the matrix dimensions. It does not authorize appending beyond the available columns or imply that old commitments survive an enlarged parameter set. Capacity growth and parameter transitions need a separate construction, even when the number of edits within a fixed capacity is unrestricted.

## Fresh additive witnesses have a different budget

Suppose instead that each update introduces a newly sampled short opening u_t, and the current opening is their sum. From ||u_t||<=B alone, the generally valid triangle bound is

```text
||sum_t u_t|| <= T B.
```

Unlike a fixed deterministic map, independently generated randomness does not telescope just because the associated message changes cancel. A square-root estimate would need a distribution, independence conditions, tail probability, and a treatment of adaptively selected updates. It is not a worst-case guarantee following from the individual norm bounds.

This is the issue explicitly accounted for in Wee–Wu's homomorphic update discussion. It does not contradict the fixed-map calculation above. Choosing a larger norm bound also changes the associated SIS parameters; enlarging a verifier's acceptance bound while retaining an old hardness claim is unjustified. Fixed capacity, bounded update count, current support size, and the security parameter must be separate variables.

Reusing precomputed deterministic contributions might avoid accumulation of fresh randomness in an adaptation. It would change its distribution, privacy properties, and possibly its setup assumptions. For public CT records, privacy may be unnecessary, but the binding reduction and parameter-storage costs still need to be established for that modified construction. This observation is not asserted to improve on the earlier deterministic VC.

## Digit decomposition is not a linear update map

Another approach keeps witnesses small by decomposing current values into digits. Let D_b(x) be the canonical k-digit base-b representation of 0<=x<q, with b^k>=q, and let g=(1,b,...,b^(k-1)). Then g D_b(x)=x as an integer identity.

For an update, the exact small difference is

```text
Delta_D = D_b(x') - D_b(x),
g Delta_D = x' - x,
||Delta_D||_infinity <= b-1.
```

For a fixed matrix A, maintaining t=A D_b(x) modulo q by t'=t+A Delta_D is therefore correct. But D_b(x'-x) generally differs from Delta_D. A carry such as binary 7 -> 8 changes several digits. This is a failure of additivity of the digit map, not of the underlying linear matrix operation.

The Cini et al. slides use the map A G^(-1)(f) and recursively compose it into a commitment tree. Their [publisher's notes](https://link.springer.com/chapter/10.1007/978-3-031-68403-6_7) also distinguish a short opening from a canonical decomposition when discussing homomorphism. The elementary update calculation here concerns a canonical digit map; it does not establish the correctness or soundness of that paper's complete folding protocol under an incremental modification.

A stateful log can retain old values and compute their exact digit differences. This avoids the need for a stateless update, which is not required by our log objective. It still costs work at each affected commitment layer. Ordinary path maintenance visits the path; a completed-child forest can defer parent work until a carry, but needs its own checkpoint and historical-proof construction. No public-coin challenge or previously generated Fiat–Shamir proof can be assumed reusable merely because a modular relation is linear.

## A short hierarchy must also have short local objects

Let a hierarchy have h local arities B_l=2^(a_l), where a_l are positive integers and sum_l a_l=L=log2 N. Suppose a proposed **independent local proof format** costs at least c a_l^p units at level l, for p>=1 and a fixed c>0. Convexity gives

```text
total local cost >= c sum_l a_l^p >= c L^p / h^(p-1).
```

For p=1 the sum is at least c log2 N, regardless of h. For p=2 and h=O(log log N), it is Omega((log N)^2/log log N). This is a conditional statement about the specified local encoding cost and independent composition, not a lower bound on all lattice proofs. It does not apply automatically to cross-level aggregation or a compressed global argument.

The exact integer minimum for p=2 is also simple. Write L=h a+r with 0<=r<h. If two parts differ by at least two, moving one unit from the larger to the smaller strictly reduces the sum of their squares. Hence the minimum is

```text
(h-r) a^2 + r(a+1)^2.
```

It is attained by r parts of size a+1 and h-r parts of size a. The Rust test exhaustively checks this against all positive compositions through L=16. The units are an abstract cost model, not measured proof bytes.

This matters when a group's fixed-size element is replaced by a lattice object whose dimension or coefficient precision grows with local width. Such growth cannot be hidden inside an O(1) local proof cost. Published O(...) upper bounds alone do not imply the lower-bound hypothesis above; it must be checked against the actual selected parameters and serialization. The present review deliberately does not infer a universal log-squared lattice-proof lower bound.

## Historical prefix consistency is still a separate statement

A position-binding VC prohibits two values at one position under the same commitment. A transparency log must also prove that two **different** commitments agree on every earlier position. Additive commitment updates give an honest algorithm but do not, by themselves, give a succinct proof that a malicious server changed only the allowed suffix.

An adaptation must specify a prefix relation, including length binding, and reduce acceptance of that relation plus a conflicting old-position opening to its precise assumption. The reduction must cover the public update/precomputation material actually exposed across all levels. It must also account for retained witnesses for arbitrary historical endpoints; retaining only a current opening vector is insufficient. These requirements remain open for the lattice adaptations examined here.

## Rust evidence and next construction requirements

[The three exact Rust tests](../tests/lattice_update_accounting.rs) cover fixed-map telescoping under long bounded edit histories, signed versus modular differences, every pair of old/new values for several small moduli and digit bases, and the independent local-cost inequality. They use tiny integers and deterministic matrices. They implement no lattice setup, Gaussian sampler, PCS, or cryptographic verifier, and establish no concrete security level.

```sh
cargo test --locked --test lattice_update_accounting
```

The three algebra tests pass on Rust 1.85 and the current stable toolchain. At the end of this lattice-update study, the complete ATS suite passed 50 tests with all features and 28 without default features; formatting and Clippy checks passed. These checks validate code behavior, not a lattice security reduction.

The [subsequent RoKoko experiment](ROKOKO_UPDATE_SCREEN.md) implements sparse maintenance of an upstream basic matrix commitment and two canonical recursive layers in a separate Rust harness. Its 118 ring multiplications per replacement avoid full matrix recomputation in the measured fixed configurations. All 180 full-state comparisons pass; no opening protocol or log security claim is attached to those configurations. This provides a measured primitive to evaluate, while preserving the distinction between root maintenance and historical proofs.

The study keeps a potentially useful route open: deterministic or canonically normalized state can avoid an edit-count norm penalty. To turn that into a qualifying log, the remaining work is to choose a commitment with favorable local costs, give a prefix-security reduction under its actual parameter distribution, and implement and measure every required historical interface. Neither the existence of a linear update equation nor a smaller static PCS size establishes the requested theoretical and practical improvement.
