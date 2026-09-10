# Greedy square witnesses: precision, storage, and a Rust screen

Research date: 2026-09-09. A known recursive square-root algorithm makes large greedy sum-of-squares witnesses substantially faster in the measured Rust backend. An operand-sensitive analysis also removes unnecessary logarithmic factors from a uniform-size upper bound. **This is an arithmetic improvement using prior art, not a new range argument or a SOTA transparency log.**

A subsequent [Rarus review](PROOF_UPDATE_RESEARCH.md#rarus-constant-verification-still-has-a-concrete-cost) examines a newer finite-field range argument. Its interface does not directly supply the exact integer/rational range backend required here.

## Why this component matters

The [coefficient-window interface](COEFFICIENT_WINDOWS.md) requires authenticated inequalities over exact rational or integer values. A nonnegative integer has a sum-of-squares witness, but existence, witness construction, and cryptographic verification have different costs.

[Pollack and Treviño](https://math.colgate.edu/~integers/sjs15/sjs15.pdf) give randomized four-square algorithms and explicitly count arithmetic operations on large integers. Their bit-cost conversion multiplies by the corresponding multiplication cost. This distinguishes a short witness from a cheap algorithm; it does not establish a cubic lower bound for the problem.

A more general existence theorem does not settle construction time either. [Koprowski's global-field algorithms](https://arxiv.org/pdf/2111.08558) explicitly use ideal factorization, norm equations, and square-class bases. The introduction and four-square algorithm were inspected as a possible compression lead; no quasilinear rational-witness compression or compatible cryptographic backend was established from that review.

The indexed [DewTwo Section 6, PDF page 29](https://eprint.iacr.org/2025/129.pdf) specifies greedy integer-square decomposition. Its displayed analysis charges every root operation at the initial bit width. The screen below implements that greedy choice with two square-root backends. The authors' full range-proof implementation was not available and is not the benchmark comparator.

## Summing the actual precisions

For an integer x>=0, repeatedly set

```text
y_j = floor(sqrt(x_j)),
x_(j+1) = x_j - y_j^2,
x_0 = x,
```

until the residual is zero. Every positive residual strictly decreases, and telescoping gives x=sum_j y_j^2. Let b_j be the bit length of a positive x_j and let b=b_0. Since

```text
0 <= x_(j+1) <= 2 y_j < 2 sqrt(x_j) < 2^(1+b_j/2),
```

every positive next residual satisfies

```text
b_(j+1) <= 1 + ceil(b_j/2) <= b_j/2 + 3/2.
```

Thus b_j < b/2^j + 3. More precisely, while b_j>=3, the excess b_j-2 at least halves with upward rounding. Within ceil(log2(max(b-2,1))) steps the residual has at most three bits. Integers from zero through seven need at most four further greedy squares. Consequently the number k of nonzero roots satisfies

```text
k <= ceil(log2 b) + 4, for b>=1.
```

The zero input has an empty witness. The small residual bound includes repeated unit squares; it does not count only distinct square values.

Let F(t) bound a root-and-remainder computation on t-bit input, including its ordinary arithmetic. Assume F is nondecreasing, F(t)/t is nondecreasing, and F(2t)=O(F(t)). These regularity conditions hold for the usual polynomial and quasilinear cost bounds. Summing the geometrically decreasing precisions gives

```text
sum_j F(b_j) = O(F(b)),
```

with the constant-size tail charged separately. It is unnecessary to multiply F(b) by the total number of roots. In particular, a root backend bounded by O(M(b) log b) gives the same bound for the entire greedy decomposition. With O(M(b)) root and remainder, decomposition is O(M(b)). Here M is an appropriately regular integer multiplication bound; these are conditional cost derivations, not a claim that this Rust library implements the fastest multiplication or division algorithms.

The roots also have a useful aggregate size bound. Their bit lengths c_j satisfy c_j<=ceil(b_j/2). Combining this with the displayed recurrence gives

```text
sum_j c_j <= b + 2k.
```

Therefore independently packed roots require O(b) bits, rather than k copies of a b-bit slot. Byte rounding adds at most one byte per root; allocation headers and capacities are additional implementation costs. A first root for a positive b-bit input already needs at least ceil(b/2) bits. Hence the materialized witness has Theta(b) bits in the worst case, even though it contains only O(log b) integers.

## A recursive Rust backend

The [standalone crate](../benchmarks/range-witness/README.md) implements Zimmermann's recursive integer square root, as described in the [GNU MP algorithm manual](https://gmplib.org/manual/Square-Root-Algorithm). It splits a normalized input into four parts, recursively handles the upper two, and extends the root with a division and at most one correction. All arithmetic in this implementation is Rust `num-bigint`; GMP and C++ are not dependencies.

An [Isabelle formalization by Manuel Eberl](https://isa-afp.org/entries/Karatsuba_Sqrt.html) provides independent primary-source evidence for the mathematical algorithm. This repository's Rust translation, its normalization code, and its arithmetic dependencies have not been formally verified by that development.

The implementation pads by either zero or two bits. Undoing two bits of padding uses an exact identity: if the normalized root is 2s+t, t in {0,1}, and 4x=(2s+t)^2+r, then

```text
x - s^2 = s t + (r+t^2)/4.
```

This returns the remainder without another full-size squaring. The small base case uses the native exact `u64` square root.

The comparison backend is `num-bigint` 0.4.6's Newton square root followed by subtraction of the square. Both methods select exactly the same greedy roots, including their order. The pinned library's division source uses Knuth's digitwise algorithm, so a conservative bound for this concrete recursive implementation is O(b^2) bit work at fixed machine-word width. The conditional O(M(b)) result above requires a suitably fast division/root backend; the measured speedup does not establish that asymptotic implementation claim.

## Paired measurements

The [complete artifact](../benchmarks/range-witness-2026-09-09.json) records 12 independent processes: three repetitions at each of four bit widths, with three deterministic SHA-256-expanded inputs per process. Both modes receive the same warm-up. Method order alternates within a process and across repetitions; the middle repetition reverses the size order. Source, lockfile, manifest, and release-binary hashes are recorded.

The timed region includes cloning the input, constructing every greedy root and remainder, and retaining the root vector. Input generation, exact checks, serialization, and all cryptographic proof operations are outside that region. Every pair is checked for identical roots and an exact sum of squares. The packed-bit and root-count bounds are also checked for all 36 measured inputs.

Results on Apple M4 Pro, arm64, macOS 26.6.2, Rust 1.98.1:

| Input bits | Recursive construction | Newton reference | Newton / recursive | Nonzero squares |
|---|---:|---:|---:|---:|
| 1,024 | 9.33 us | 5.63 us | 0.60 | 9-12 |
| 16,384 | 61.1 us | 148 us | 2.42 | 12-16 |
| 262,144 | 2.49 ms | 48.0 ms | 19.25 | 17-20 |
| 1,048,576 | 32.7 ms | 982 ms | 30.04 | 19-22 |

Each time is the median of three process medians, each computed from three paired inputs. The ratio divides those medians; it is not a claimed worst-case speedup or a ratio for every individual pair. The recursive method loses at the smallest tested size. Whole-process peak RSS ranges from about 1.6 to 6.3 MiB and includes both modes and validation, so it cannot establish a per-method memory advantage. The input fixtures are general positive integers, not measurements of complete log queries.

Two Rust tests cover exhaustive values through 65,535 with an eight-bit base case that forces recursive paths, large exact-square and power-of-two boundaries, seeded larger integers, complete decomposition equality, exact sums, and size bounds. They pass on stable Rust and Rust 1.85; all-target Clippy passes with warnings denied. The independently tested production base case is 64 bits. These are finite arithmetic checks, not security tests for a range-proof protocol.

## Implication for the log construction

This screen lowers a plausible witness-generation cost and makes its storage accounting more precise. It does not supply an extractor, commitment linkage, a noninteractive security theorem, inclusion proofs, or consistency proofs. It also leaves the earlier [integer append measurements](INTEGER_COMMITMENT_SCREEN.md) unchanged.

For an integer endpoint bound on a positional window, the radicand can have Theta(i log alpha) bits at position i. A materialized greedy witness can therefore still have Theta(i log alpha) bits. Caching such explicit witnesses independently for every historical position can cost quadratically many bits in the record count; reconstructing them requires the large-integer work above. This is a limitation of that explicit cache, not a lower bound against compressed, symbolic, or different cryptographic representations.

The result is a usable arithmetic component and an improved cost analysis. Establishing a general-log improvement still requires a complete proof backend, arbitrary-history algorithms, and favorable matched end-to-end measurements.
