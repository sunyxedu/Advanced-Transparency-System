# Direct integer-commitment update screen

Research date: 2026-09-09. The [integer-prefix lemma](INTEGER_PREFIX_RELATION.md) provides an exact relation but does not provide a fast commitment update. This experiment implements the direct arithmetic in a separate [Rust harness](../benchmarks/integer-append/README.md). It finds a substantial cost for producing successive bases. **It is not an implementation or benchmark of DewTwo, a security assessment of that paper, or a SOTA transparency log.**

## Representation and charged work

For capacity N=2^L, use the 255-bit BLS12-381 scalar prime q, K=7L, alpha=q^K, and canonical record digits v_i in [0,q-1]. A digit is SHA-512 of a domain-separated record, reduced modulo q. The fixture computes

```text
E_n = sum_(i<n) v_i alpha^i,
B_i = 2^(alpha^i) mod M,
C_n = 2^E_n mod M.
```

M is a seed-derived odd 3072-bit integer with its top bit set. Its factorization and group properties are not certified. The base 2 is a unit because M is odd. This suffices for checking these arithmetic identities; it does not instantiate an unknown-order security assumption. The prime-power scale is motivated by [the accessible DewTwo construction text](https://eprint.iacr.org/2025/129.pdf), but using that scale alone does not reproduce its parameters or protocol.

The **streaming mode** hashes a record, raises B_i to its digit, updates C, encodes a checkpoint, and computes B_(i+1)=B_i^alpha. It includes the refresh after the final sample, so every charged append leaves the state ready for the next one. The **cached mode** uses an existing B_i and performs the other same operations. Table construction is timed separately and is never counted as free total work. A checkpoint contains an eight-byte length and a 384-byte group residue; it has no signature or proof.

At fixed modulus and digit sizes, the streamed refresh uses Theta(log alpha)=Theta(L log q) modular multiplication work in the implemented exponentiation. The pinned `num-bigint` 0.4.6 source, `src/biguint/power.rs` and `src/biguint/monty.rs`, selects Montgomery arithmetic for odd moduli and uses a fixed four-bit exponent window. Each call rebuilds its internal Montgomery context and small powers table. The measured timings therefore apply to that backend and invocation pattern, not an optimal modular-exponentiation implementation.

There is also an elementary, narrowly scoped addition-chain constraint. Starting with the formal symbol X and identity, multiplication and inversion can only produce monomials X^e. After t multiplications, every obtainable exponent has absolute value at most 2^t: multiplication adds two prior exponents and inversion preserves absolute value. Producing formal X^alpha therefore needs at least ceil(log2 alpha) multiplications. This concerns a fresh formal base without its precomputed powers; it is not a lower bound for all integer commitments, finite-group algorithms, setup-assisted methods, or transparency logs.

Caching all N positional bases instead takes O(N) group payload and O(N log alpha) work with this direct construction. Caching only the occupied prefix scales those quantities with occupancy. Both modes still need record storage and an additional design for historical openings and consistency proofs. Maintaining a small current root does not supply such a design.

## Measurements

The [complete artifact](../benchmarks/integer-append-2026-09-09.json) records nine fresh processes on an Apple M4 Pro, 48 GiB RAM, macOS 26.6.2, with Rust 1.98.1 and native CPU optimization. Each process performs 16 appends in both modes. Capacity dimensions and mode order vary between processes. Prefix precomputation always precedes both modes, and no warmup samples are discarded. Results below are medians of the three process medians, except the precomputation column, which is the median of the three batch times.

| Provisioned capacity N | Bits of alpha | Streaming append | Included basis refresh | Cached append | Precompute 16 bases and next basis |
|---|---:|---:|---:|---:|---:|
| 16 | 7,136 | 18.531 ms | 17.850 ms | 0.674 ms | 288.786 ms |
| 4,096 | 21,408 | 53.474 ms | 52.801 ms | 0.677 ms | 849.484 ms |
| 1,048,576 | 35,680 | 89.177 ms | 88.497 ms | 0.674 ms | 1,424.315 ms |

Only 16 records are appended in every row. The experiment varies the exponent parameter associated with capacity; it does not measure a million-record occupied log. Across processes, streaming-append sample medians range from 18.417 to 18.597 ms, 52.834 to 54.326 ms, and 88.899 to 89.835 ms respectively. These are observed process ranges, not confidence intervals or worst-case guarantees.

The 16-entry table has 5,760 or 5,761 bytes in minimal integer encoding, excluding allocation overhead. The first entry is the small integer 2. At fixed 384-byte entries, a full-capacity table would occupy 6 KiB, 1.5 MiB, or 384 MiB respectively. Only the prefix table was allocated; these full-capacity payloads are calculations. The 16 input records occupy 512 bytes. Whole-process peak RSS ranges from approximately 2.23 to 3.59 MiB and also includes the direct reference calculations; it is not an authentication-storage measurement.

The table payload is not the harness's complete memory usage. The program also retains both modes' checkpoint arrays, timing samples, the next basis, modulus and exponent parameters, current arithmetic temporaries, and the whole-integer reference state. For a future streaming manager, the current root and next basis alone require up to two fixed-width residues; alpha itself requires O(log alpha) bits. Neither that manager-state count nor the process RSS substitutes for the missing historical proof archive.

All **144 paired checkpoints** and nine final next bases agree. At positions 1, 8, and 16 of each run, constructing E independently and evaluating 2^E also agrees, giving **27 direct exponentiation checks**. These reference checks are outside append timing. The final encoded integers contain approximately 107,294, 321,375, and 535,455 bits, already with just 16 records. They illustrate why an integer witness must be counted in bits.

## Consequence for the candidate

This direct implementation does not improve the measured hash references: even cached append arithmetic is about 674 microseconds, while [the separate published-belt reference experiment](GENERAL_LOG_BENCHMARKS.md#published-belt-historical-queries) measured append/root publication below one microsecond at a million records. Those are different experiments and statement scopes, so no matched security-level speedup or protocol ratio is inferred. The integer screen has fewer implemented responsibilities, including no historical proof service.

Precomputation removes the observed dependence on L from the online arithmetic, but moves it into setup and table storage. A better exponentiation backend could change constants. Changing alpha, using another commitment representation, or avoiding explicit positional bases would require a new analysis. This result rejects the measured direct substitution as the requested improvement; it does not reject the whole integer-argument research direction.

The next mathematical requirement is an exact extraction theorem that connects the same committed encodings to both digit openings and the bounded-denominator prefix relation. The [integer argument requirements](INTEGER_ARGUMENT_REQUIREMENTS.md) separate that condition from modular checks and record the scope of the newer sources examined.

Validation: the nine release runs completed with all embedded equality checks; artifact source, lockfile, and binary fingerprints match; formatting, Clippy with warnings denied, and `cargo +1.85.0 check --locked` pass for the standalone crate. The ATS core was unchanged in this experiment; its preceding all-feature run passed 54 tests.
