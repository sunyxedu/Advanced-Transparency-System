# Detached geometric prefix checks in the classical random-oracle model

Research date: 2026-09-10. This note derives a detached form of the [geometric prefix relation](GEOMETRIC_PREFIX_RESEARCH.md). The local prefix-disagreement reduction uses classical oracle rewinding and the explicitly specified missing-power assumption, without an Algebraic Group Model restriction. It accounts for adaptive statements, unqueried final transcripts, repeated field challenges and nonuniform hash reduction. This is a conditional argument for a local field-valued relation, not unconditional security, a machine-checked proof, a complete CT protocol or a SOTA result.

The [Rust experiment](../benchmarks/recursive-compiler/examples/detached_geometric_prefix.rs) implements a verifier that derives its own challenge. It retains ordinary historical witnesses and measures the remaining linear prover work. The root library, prior experiments and dependency locks are unchanged from commit `7cfa773`. This construction follows from the preceding equations; no novelty claim is made for hashing, geometric sums, interpolation or rewinding.

## Public relation and exact input

Use the preceding study's exact distribution, with prime-order asymmetric pairing groups, polynomially bounded q, `3q<p`, uniform nonzero tau and width `B<=q-1`:

```text
P_k = [tau^k]_1, k=0,...,2q except k=q+1;
A_k = [tau^k]_2, k=0,...,q;
H = [tau^(q+1)]_1 is unavailable;
T = e(P_1,A_q).
C_n = [sum_(j<n) v_j X^(j+2)]_1.
```

Assume recovering H from precisely these arrays is infeasible. This is an explicit structured-power assumption, not just discrete-log hardness. Parameters must have the specified distribution and authenticated provenance; exposing H through another same-secret setup invalidates the premise. The experiment checks point membership, nonidentity bases, generators, the missing slot and `3q-2` two-term pairing consistency equations. These checks do not prove that the secret is unknown. Its reproducible public-seed fixture is insecure for deployment.

A statement contains a fixed 32-byte application context, old length m, new length n and two G1 commitments, with `0<m<n<=B`. The parameter set is pinned before the game. The exact raw hash input is

```text
ASCII("ATS-GEOMETRIC-PREFIX-FS-v1") || 0x00 || key || statement.
key = q:u32le
      || for k=0,...,2q: availability:u8 || [P_k:48 bytes if available]
      || for k=0,...,q: A_k:96 bytes.
statement = context:32 bytes || m:u32le || n:u32le
            || C_old:48 bytes || C_new:48 bytes.
```

Group encodings are arkworks canonical compressed encodings with validated decoding. Only the missing slot has availability 0; all other entries have 1. The key encoding occupies `194q+101` bytes, the domain 27 bytes, and the statement 136 bytes. Lengths, group encodings and fixed ordering make the accepted encoding injective. The experiment limits B to 256. It constructs and validates a typed parameter set; it does not implement an untrusted parameter-file decoder or ceremony importer.

Let the raw oracle return 512 bits. Interpret the result as a **little-endian** integer and reduce it modulo p:

```text
r = LE_integer(SHA512(raw_input)) mod p.
```

There is one hash query, without counters or retries. The verifier rejects if `A_1-r A_0=0`. Zero is allowed. The implementation preabsorbs the entire domain and key into a clonable SHA-512 state. This computes exactly the same hash as supplying the whole raw input; it does not replace the key by a shorter digest. Key preprocessing is charged once and remains O(q), while each subsequent hash processes 136 dynamic bytes and final padding. A test and the retained transcript replay compare both ways of hashing.

The proof consists of one canonical 48-byte G1 point W. With `D=C_new-C_old`, the detached verifier checks

```text
e(D,A_q-r^m A_(q-m)) = e(W,A_1-r A_0).                 (1)
```

It parses its own statement and proof, validates each point and requires exact equality with its canonical re-encoding, derives r and rejects malformed lengths, noncanonical points, trailing bytes and the zero denominator. Its public verification entry point has no challenge argument. The caller must supply the intended authenticated statement and application context; hashing them does not authenticate them. Empty and equal-length cases remain outside this proper-prefix experiment.

An honest historical prover computes

```text
W = sum_(i<m) r^i (W_i,n-W_i,m),
W_i,n = sum_(j<n,j!=i) v_j P_(q+1-i+j).
```

The ordinary opening equation is `e(C_n,A_(q-1-i))=e(W_i,n,A_0) T^v_i`. For an honest extension, the geometric-series identity proves (1). Since r is deterministic, this implementation can produce and later verify a detached proof. Context binding does not imply proof uniqueness: for m=1 the response is independent of r, and for D=0 an honest response is zero. Tests explicitly preserve these valid cases.

## Interpolation fact used by the reduction

Fix the same D,m and obtain m accepted responses at pairwise distinct allowed challenges. The identity

```text
(X-r) sum_(i<m) r^i X^(q-1-i) = X^q-r^m X^(q-m)
```

and nondegeneracy imply `e(W(r),A_0)=e(D,sum_(i<m) r^i A_(q-1-i))`. Inverting the scalar Vandermonde matrix on these challenges gives, for any chosen i<m, a group point Y_i satisfying

```text
e(Y_i,A_0) = e(D,A_(q-1-i)).                          (2)
```

This combines public group responses directly. It neither knows their discrete logarithms nor requires algebraic representations of oracle queries or outputs. The [preceding derivation](GEOMETRIC_PREFIX_RESEARCH.md#extraction-from-accepted-responses-without-agm) proves this interpolation identity independently of challenge origin.

A winning local disagreement contains (1), an index i<m and two accepted ordinary endpoint openings U_old,U_new with `delta=v_new-v_old != 0`. Once (2) is available at that index,

```text
H = (Y_i-U_new+U_old)/delta.
```

The index, values and endpoint witnesses may depend on the hash answers. After collecting the responses, the reduction uses the disagreement from any one winning continuation. All interpolated openings pertain to the same two commitments and lengths.

## Exact raw-query reduction

This is a **classical random-oracle** statement. It assumes black-box execution that can save and reset the entire classical adversary state and its random tape. It is not a quantum-oracle argument or a claim that the concrete SHA-512 function is an ideal oracle.

Write `L=2^512` and

```text
mu = ceil(L/p)/L <= 1/p + 1/L,
M = B-1,
alpha = (M-1) mu.
```

Each field value has at most `ceil(L/p)` raw preimages. Consequently any fixed set of k field values receives probability at most k mu. In particular, an honestly fixed transcript fails the public denominator check with probability at most mu. No perfect-uniformity premise is used.

Let a classical adversary make at most Q distinct raw oracle queries in total. Count queries to malformed inputs, unrelated domains, different contexts and abandoned candidate statements, as well as the transcript eventually output. Repeated identical raw queries reuse their answers and do not count as fresh queries. A winning output must pass all the publicly checkable equations above under the pinned setup. Split its total winning probability epsilon into three disjoint events:

1. **Direct cases**, probability a: D=0 or m=1. If D=0, the conflicting ordinary openings already recover H by setting Y_i=0. If m=1 and D is nonzero, any accepted allowed challenge implies (2) with Y_0=W, so again H is recovered immediately. This reduction does not rewind.
2. **Unqueried final input**, probability b: D is nonzero, m>=2 and the complete final raw input was never queried by the adversary. Condition on its entire output, random tape and previously answered queries. Write d and w for the mathematical G1 exponents of D and W, for analysis only. For an allowed r, (1) is equivalent to

   ```text
   d sum_(i<m) r^i tau^(q-1-i) - w = 0.
   ```

   This nonzero polynomial has exact degree m-1 and leading coefficient `d*tau^(q-m) != 0`. The fresh raw answer therefore gives success probability at most `(m-1)mu<=alpha`. Averaging gives `b<=alpha`. The reduction never computes d or w. The D=0 and m=1 exceptions cannot be hidden inside this root bound.
3. **Queried final input**, probability eta: D is nonzero, m>=2 and its complete final input was queried. Thus `epsilon=a+b+eta`.

For Q>=1 and eta>0, choose J uniformly in `{1,...,Q}` before running the adversary. At its J-th fresh query x, save its complete state immediately **before** answering x, including its fixed random tape and the table of earlier oracle answers. Assign conditional winning probability zero to executions that never reach this query, to inputs that do not decode as an admissible statement in this case, or to continuations whose final output uses a different raw input. For a valid saved state s, let p_s be the probability that a fresh continuation wins with final input exactly x. Averaging over setup, tape, J and the earlier query history gives

```text
E_s[p_s] = eta/Q = rho.
```

This equality permits adaptive statement selection and arbitrary intervening oracle queries: a queried winning output names exactly one first occurrence among the at most Q fresh queries. Since `0<=p_s<=1`, states with `p_s>=rho/2` have probability at least rho/2.

At such a saved state, repeatedly restore the same adversary state and random tape. Keep **only** the oracle table from before x. Resample a fresh uniform 512-bit answer for x and simulate all later fresh queries consistently within that continuation. Discard later-query answers before each new continuation. Retain only publicly winning outputs whose complete final input equals x. This equality fixes the key, context, lengths and commitments across retained outputs. Keeping an old answer for x or retaining a prior continuation's suffix table would not implement this reduction.

After fewer than m distinct winning field challenges have been collected, excluding repeats removes at most `(m-1)mu<=alpha` from the next attempt's winning probability. If

```text
rho >= 4 alpha,
```

each new distinct win arrives with probability at least `rho/2-alpha>=rho/4`. The expected number of continuations to collect m of them is at most `4m/rho`. Truncating after `ceil(8M/rho)` continuations succeeds with probability at least one half at a good saved state, by Markov's inequality. Interpolating their responses and using one retained disagreement recovers H. Therefore a second reduction satisfies

```text
Adv_missing_power >= rho/4 = eta/(4Q),
continuations <= ceil(8MQ/eta),
provided eta/Q >= 4(M-1)mu.
```

A known nonnegligible lower bound on eta can set the budget and threshold conservatively. Every continuation includes public verification; interpolation is polynomial in M. The bound trades a polynomial number of repetitions for extraction probability. It does not assert that one fixed small number of forks gives this advantage. For Q=0 the queried event is absent, so `epsilon<=a+alpha` and only the direct reduction is needed.

For polynomial Q and B, a nonnegligible winning probability must yield a nonnegligible direct or queried event once alpha is negligible. These explicit reductions then contradict the stated missing-power assumption. There is no AGM premise in this reasoning. The statement is limited to this classical local disagreement game; it does not prove knowledge of complete record vectors, byte-to-field binding, padding/extent correctness, concurrency, multi-setup composition, checkpoint signatures, gossip or full-log security.

## Cost and implementation scope

The detached transform preserves the 48-byte response but requires a 136-byte statement and a pinned linear-size verifier key. It saves the interactive exchange; it does not save the historical prover's work. For a prefix of length m, the cached prover reads 2m ordinary group points, subtracts them, normalizes m differences and performs an m-point MSM, using O(m) temporary state. The verifier uses O(log m) field multiplications for r^m, two G2 combinations, two pairing terms, canonical decoding and transcript hashing.

At full width B, the local history retains `B(B+1)/2` ordinary G1 witnesses and `B+1` commitments. Before becoming full it also retains B working witness points. Building it performs B group scalar multiplications per append, or B^2 total; temporary batch normalization state is charged separately. The experiment retains B field values for independent coefficient reconstruction. Unlike the preceding interactive benchmark it does **not** maintain the extra monomial-prefix comparison triangle, so their append times and memory are not matched comparisons.

Parameters contain 2q G1 and q+1 G2 points. The verifier owns another q+1 affine G2 points and a SHA-512 state; it does not retain G1 parameters or a prepared fixed-point array. The measurement harness also retains serialized key bytes and full JSON transcripts for independent replay. These are evidence-harness costs, visible in process memory, and cannot be silently treated as absent. No production setup parser, persistence layer, network, detached forest integration or optimized coefficient prover is added.

The coefficient control expands the honest response polynomial by a nested scalar loop over m preserved and n-m appended positions, then performs an MSM on its nonzero coefficients. It is an independent correctness control, not a claim about the best polynomial-construction algorithm. No comparison here changes the general-log performance conclusion.

## Validation and measured evidence

The [retained artifact](../benchmarks/detached-geometric-prefix-2026-09-10.json) contains three sequential processes with public seeds 2800–2802. Width order is reversed in the odd process. Each process checks widths 16 and 64, four prefix families and three distinct contexts per family: 72 measured detached proofs in total. All 240 independently reconstructed commitments and all 72 expanded-coefficient responses agree. Every measured proof passes the detached verifier. Timing order within a round is fixed: prover, verifier, digest-only diagnostic, coefficient control. These are local measurements, not network latency or a matched SOTA comparison.

Median times over nine rounds per row, in milliseconds:

| Width | Prefix m→n | Detached prover | Detached verifier | Digest only | Coefficient control |
|---|---|---:|---:|---:|---:|
| 16 | 1→16 | 0.364917 | 1.452000 | 0.000500 | 0.555917 |
| 16 | 8→16 | 0.706917 | 1.444208 | 0.000333 | 0.563667 |
| 16 | 15→16 | 0.906459 | 1.460834 | 0.000334 | 0.555625 |
| 16 | 4→8 | 0.585333 | 1.455375 | 0.000334 | 0.355916 |
| 64 | 1→64 | 0.381958 | 1.502791 | 0.000417 | 1.587750 |
| 64 | 32→64 | 1.335125 | 1.471834 | 0.000333 | 1.614667 |
| 64 | 63→64 | 1.992125 | 1.488959 | 0.000334 | 1.599666 |
| 64 | 16→32 | 0.935542 | 1.467125 | 0.000333 | 0.969959 |

Proving includes statement decoding, checking the local commitments, hashing, the denominator rejection check, witness combination and proof serialization. Verification includes decoding, hashing and its pairing equation. The digest diagnostic clones the preabsorbed state and finalizes SHA-512; it excludes field reduction and is close to timer overhead. The coefficient control excludes transcript processing. Therefore its column and the detached-prover column have different boundaries and are not a complete competing-protocol comparison.

Parameter generation plus validation and verifier construction takes 47.705–53.979 ms at width 16 and 186.309–186.764 ms at width 64. Building just the ordinary histories takes 24.062–25.624 ms and 386.159–390.319 ms, respectively. Full histories contain 136 or 2,080 ordinary points and 17 or 65 commitments. The serialized keys occupy 3,399 or 12,711 bytes; the verifier has 18 or 66 affine G2 points and a 224-byte SHA-512 state on this build. Whole-process peak RSS is 3,964,928–4,046,848 bytes, including comparison data, encoded keys and retained JSON output. These are Apple M4 Pro / Mac16,11 measurements with Rust 1.98.1 on macOS 26.6.2; they do not estimate a production service's memory.

Four Rust tests pass, with Clippy warnings denied and Rust 1.85 compilation checks:

- All 16 binary width-4 histories, every proper historical prefix and two contexts give 192 detached proofs matching independently expanded coefficients, plus 64 independently reconstructed commitments. Their streaming and complete-input hashes agree.
- Canonical lengths, malformed points, truncation at every byte length, trailing bytes, changed parameters/commitments/context, invalid prefix lengths and the explicit zero-denominator check are exercised. Zero challenge remains valid. A filled missing-power slot and an oversized typed parameter value are rejected.
- The valid m=1 and D=0 cases explicitly allow an identical proof under different contexts; transcript binding is not confused with proof uniqueness.
- An independent [F17 model](../benchmarks/recursive-compiler/examples/detached_geometric_model.rs), using 256 possible raw outputs reduced modulo 17, checks 8,704 nonzero degree/root fixtures and 5,168 direct-case fixtures. All 3,551,232 raw-output equation evaluations satisfy the respective bounds. This is a finite mathematical diagnostic, not an implementation of a cryptographic adversary or a test of the rewinding probability theorem.

The committed [collector](../benchmarks/recursive-compiler/collect_detached_geometric.py) independently reconstructs all 72 complete raw inputs, hashes them with Python `hashlib`, and reduces each 512-bit integer modulo the BLS12-381 scalar modulus. All 72 hashes and field challenges agree exactly. It also parses all 750 parameter entries, including the missing-slot markers, and checks the storage/count formulas. The artifact retains full parameter, statement and proof encodings; this independent replay checks transcript arithmetic and framing, **not** elliptic-curve equations. Those are checked by the Rust harness. Neither tests nor measurements substitute for a security proof or independent review of the reduction. The artifact also preserves the three earlier process outputs made before adding the explicit point re-encoding check. They are excluded from all final medians; the final implementation was rebuilt, retested and measured again with the same seeds and ordering.

Reproduction, from the repository root:

```sh
cargo test --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_prefix --example detached_geometric_model
cargo clippy --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_prefix --example detached_geometric_model -- -D warnings
cargo +1.85.0 check --locked --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_prefix --example detached_geometric_model
cargo build --locked --release --manifest-path benchmarks/recursive-compiler/Cargo.toml --example detached_geometric_prefix --example detached_geometric_model
mkdir -p tmp
benchmarks/recursive-compiler/target/release/examples/detached_geometric_model > tmp/detached-geometric-model.json
for seed in 2800 2801 2802; do
  /usr/bin/time -l benchmarks/recursive-compiler/target/release/examples/detached_geometric_prefix "$seed" > "tmp/detached-geometric-$seed.json" 2> "tmp/detached-geometric-$seed.time"
done
python3 benchmarks/recursive-compiler/collect_detached_geometric.py tmp tmp/detached-geometric-reproduced.json
```

The `/usr/bin/time -l` command and collector environment probes are macOS-specific; the Rust examples themselves do not require these probes. Reproduced timings and RSS will vary. No dependency was added. The detached transform narrows a local security-model gap while leaving the dominant O(m) historical query cost and the full general-log objective unresolved.
