# Deferred witness maintenance in the complete Rust forest

Research date: 2026-09-10. The [local one-delta construction](DEFERRED_WITNESS_RESEARCH.md) is now integrated into the general historical log through `ForestLog::new_deferred`. The default constructor remains eager. Both modes publish the same checkpoints and return the same proof elements to the existing detached verifier. This is an improvement to the candidate's maintenance schedule, with a cost for queries to unfinished entries. It is not an established SOTA result.

The implementation is in [the forest](../src/algebraic/forest.rs) and [the deferred node](../src/algebraic/prefix/deferred.rs). It adds no dependency or cryptographic primitive. The [matched benchmark](../examples/deferred_forest.rs) includes the eager forest, the cached RFC-shaped hash log and the repository's [published belt reference](BELT_REFERENCE.md).

Subsequent optional work: [compact public prefix tables](COMPACT_PREFIX_TABLES.md) preserve these forest proof bounds with linear retained parameters per width and extra column-preparation arithmetic. The measurements and full-table parameter counts below describe the original experiment, not that new representation.

## Exact invariant and deadlines

For each width-B node, let `f_n=f_(n-1)+v L_(n-1)` be its polynomial after a completed child arrives. Ordinary opening witnesses and historical suffix quotients obey the polynomial identities

```text
P_i,n = P_i,n-1 + v [(L_(n-1)-indicator(i=n-1))/(X-i)]_1,
Q_m,n = Q_m,n-1 + v [L_(n-1)/Z_m]_1,  1 <= m < n,
Z_m = product_(j=0..m-1)(X-j).
```

The new commitment is published immediately. There is at most one pending value v and one column cursor per node. Columns before the cursor contain the new points; columns at or after it still have their old working points. A missing entry in the latest historical row is computed with the corresponding single linear correction. All older rows are complete and immutable. `Q_0,n=C_n` and `Q_n,n=0` are available directly.

Induction over column services proves that materialized and computed entries equal the eager witnesses at every phase. Queries borrow the log immutably and do not service a column. Thus an arbitrary historical query has no accumulated delta chain and remains answerable if all future appends stop. A full node can be carried upward using its published commitment while its final row remains pending.

At level l define `T_l=C[l-1]`, with `T_0=1`. Completed children arrive exactly every T_l record appends. The integrated scheduler services

```text
q_l = ceil(B_l/T_l)
```

columns on every append for each active level-l job, starting on its publication append. The job finishes after at most `ceil(B_l/q_l) <= T_l` such services, strictly before the next child arrives. This also covers unequal schedules with `B_l>T_l`; those schedules pay the larger quota. Only one job per level can be pending, including across a full-node boundary.

Before changing a carry path, the implementation checks its previous rows' deadlines. A missed internal deadline is rejected before any log mutation. Servicing uses an active-job vector, removes completed jobs with `swap_remove`, and does not scan inactive levels. No final flush is assumed or excluded from the accounting: unfinished columns are retained and reported at a stopping time.

## Operation and storage accounting

For h configured levels, a general schedule uses at most `sum_l q_l` column services per append, plus at most h immediate commitment publications. A column costs a bounded number of group/field operations independent of B. With precomputed ordinary update points it uses at most two witness scalar multiplications; deriving an ordinary update on demand adds constant arithmetic.

For the existing summable schedule, `q_0=2` and `q_l=1` above level zero. Consequently:

```text
worst append arithmetic, including maintained checkpoint: O(h),
total append arithmetic through n records: O(n(1+sum_l B_l/T_l)) = O(n),
arbitrary historical inclusion/consistency generation: O(h),
proof payload and existing verifier operation counts: unchanged, O(h),
h = Theta(log log N) along the schedule's capacity family.
```

Record hashing/copying additionally costs its byte length. Even charging a correction at each endpoint of a prefix difference gives constant work per visited node. These bounds make no assumption about which positions or intervals are queried. Repeated requests to an unfinished entry repeat its correction, so the measured query cost matters.

The O(h) statement counts cryptographic arithmetic and bounded scheduler operations. It is **not** a worst-case wall-clock or RAM allocation theorem: record vectors, node vectors and historical row vectors can allocate or resize. Node indexing is direct arithmetic indexing, but growing the archive can copy many vector entries on a single append. The Rust implementation retains its fixed-capacity and maximum-width limits. The result removes the eager candidate's width-sized arithmetic burst; it does not beat the belt's constant logical-hash append bound.

Completed rows have exactly the eager node's layout, including the duplicated zero-prefix commitment and final identity. A fully serviced width-B node retains `(B+1)(B+2)` group elements. A pending final row can retain up to B additional working points relative to that completed state. At other phases fewer historical points may have been materialized, but capacity has already been reserved for those rows. A smaller live-point count is therefore not a claim of equal-sized heap savings.

Pending values, cursors and job entries add O(h) metadata. At most one temporary working row per level remains beyond the eager completed state. Charging every allocated node to its completed-child insertions preserves O(n+h) historical authentication state under the summable schedule. The existing public tables remain O(N^(2/3)); raw records and vector metadata count separately. Total state still includes capacity-dependent parameters. There is no improvement to the full-state asymptotic from this change.

## Security scope

The update equations are identities of formal polynomials before evaluation at a setup point. Scheduling exposes neither a new polynomial degree nor a new public parameter. Honest checkpoints and proof values are identical for every record sequence, historical endpoint and service phase. The accepted statement/proof language and verification algorithm are unchanged. Under the same public setup and computational model, an attack against that language is already an attack against the eager verifier; changing when honest witnesses are materialized supplies no stronger security claim.

This transfers the existing [conditional security scope](ALGEBRAIC_SECURITY.md) and [forest argument](FOREST_RESEARCH.md), including their limits. It does not provide a new complete deployment proof, machine-checked implementation verification, side-channel theorem, authenticated ceremony, signatures or gossip protocol. Benchmark setup secrets come from public fixture seeds and are insecure for deployment. A fixed-size digest cannot be unconditionally binding for unbounded logs; mathematical precision requires stating the computational assumptions rather than promising that no attack is possible.

## Conformance evidence

The local library test runs all 16 binary width-four histories in both cached and uncached parameter modes. At every one of the five service phases per insertion, it compares all available historical commitments, ordinary openings and suffix quotients with the eager implementation: 2,240 commitment comparisons, 3,200 ordinary witness comparisons and 5,440 suffix comparisons. After each row finishes, its full arrays, working state and retained-point count match the eager node. Overlapping pending updates and updates to a full node are rejected.

The whole-forest test fills schedules `[2,2,4]`, `[2,8]`, `[4,2]` and `[2,2,2,4]`, alternating cached and uncached public updates. Across 72 appends it compares every historical inclusion position and every ordered prefix pair after each append: 7,736 inclusion and 8,644 consistency comparisons. Current roots also match independent recursive flat-basis reconstruction. Records include empty, repeated, binary and distinct indexed values.

Every append checks the exact conservation identity

```text
columns_serviced + pending_columns = sum_l floor(n/T_l) B_l,
```

the deadline-derived pending count, and the active-job/column bounds. Queries leave counters unchanged. Each final full-capacity log still has unfinished work; full and invalid-range rejections leave it unchanged. After dropping both logs and prover parameters, 144 inclusion proofs and 144 consistency proofs pass both direct and batched detached verification. A separate private-state fault test checks rejection before carry mutation when a service job is deliberately omitted.

All 62 root-crate tests pass in release mode, as do the 37 tests without default features. The new whole-forest conformance test also passes with debug assertions enabled. Formatting, Clippy for all targets with warnings denied, and Rust 1.85 checks for all targets pass. These checks support implementation conformance; they are not cryptographic security proofs.

## Matched measurement protocol

The final experiment uses three sequential processes, public setup seeds 2600–2602 and 16,384 eight-byte indexed records per algorithm. The width schedule is `[2,2,2,2,4,8,16,64]`, with capacity 524,288. Algorithm order is reversed in the middle process. A separate 32-record pilot is retained but excluded from final statistics. The shared setup includes generation and validation of two degree-64 power sequences, parameter derivation and ordinary-update precomputation.

Each append sample includes record retention and retrieval of the maintained current root. The hash controls explicitly retain raw record vectors too. Forest maintenance runs within the append timer. Query stops are 8,191, 8,192, 8,193, 16,383 and 16,384; fixtures include current first/middle/last positions, earlier checkpoints, adjacent consistency and arbitrary earlier endpoint pairs. No favorable query distribution is inferred from these fixtures.

Query times include historical checkpoint reconstruction and typed proof construction. Encoding and network transfer are excluded. Verification is timed separately; the forest uses the existing batched verifier with fresh private OS randomness after the proof is fixed. Logical payload counts exclude caller-pinned statements and transport framing. An internal comparison encoding checks every forest checkpoint/proof field and shape; it is not a public serialization format.

Across the final processes, all 49,152 eager/deferred checkpoint pairs and all 120 complete forest proof encodings agree. All 480 measured verifier calls across the four algorithms accept. The artifact retains each append and query sample, service counters, snapshot point counts and process resource reports. Whole-process RSS includes shared parameters, comparison roots/proofs, timing arrays and the current algorithm; it does not isolate any algorithm's server memory.

One constant-work difference also affects this comparison: deferred publication copies the new commitment into `Q_0,n`, whereas the eager implementation separately recomputes that same point. Deferred columns normalize individually; the eager implementation uses row batch normalization. Timing changes must not be attributed solely to moving otherwise identical work between appends.

The [evidence artifact](../benchmarks/deferred-forest-2026-09-10.json) contains the raw final processes, the excluded pilot, summary rules, source fingerprints and validation scope. Full checkpoint and proof values were compared during execution; the artifact retains comparison digests rather than a complete group transcript for offline cryptographic replay.

## Results and the remaining obstacle

Each append column below is the median of three process statistics. P99 uses the nearest-rank definition within a process; the last column is the median of its three observed maxima. All values are microseconds. These are measurements on the recorded host, not worst-case latency guarantees or confidence intervals.

| Implementation | Mean append + root | P99 | Observed maximum |
|---|---:|---:|---:|
| Eager forest | 859.615 | 3911.625 | 14058.042 |
| Deferred forest | 710.250 | 1421.458 | 1945.666 |
| Cached RFC-shaped hash tree | 1.751 | 3.000 | 38.667 |
| Published belt reference | 0.951 | 1.625 | 35.500 |

The scheduler reduces the candidate's observed append bursts. Its average also benefits from avoiding the duplicate zero-prefix computation described above; this is a constant-factor implementation saving. Both forests remain far slower than the hash controls. The measurements do not turn the O(h) arithmetic result into a constant worst-case append result.

The following are per-fixture median query times across the three processes, measured after append 16,384. An inclusion fixture is written as `(checkpoint size, position)`; a consistency fixture gives its two endpoint sizes. Times are microseconds and include historical checkpoint reconstruction.

| Query | Eager forest | Deferred forest | RFC hash tree | Belt |
|---|---:|---:|---:|---:|
| Inclusion (16384, 0) | 4.292 | 3.917 | 0.208 | 3.625 |
| Inclusion (16384, 8192) | 4.459 | 106.584 | 0.208 | 3.667 |
| Inclusion (16384, 16383) | 4.042 | 709.917 | 0.167 | 1.791 |
| Inclusion (5461, 0) | 11.292 | 10.917 | 2.625 | 8.208 |
| Inclusion (5461, 5460) | 7.958 | 8.000 | 1.458 | 8.625 |
| Consistency 16383 → 16384 | 18.417 | 1441.125 | 3.125 | 8.375 |
| Consistency 5461 → 16384 | 14.000 | 13.500 | 1.500 | 9.333 |
| Consistency 4096 → 8192 | 6.000 | 6.000 | 0.125 | 14.667 |

After a carry, queries that need unfinished entries pay visible arithmetic costs; the latest inclusion and adjacent consistency fixtures expose that cost at multiple levels. Completed historical entries still use their cached rows. Sub-microsecond hash timings are close to timer and call overhead and are not estimates of a deployed service's latency.

| Same query | Forest payload, either mode | RFC payload | Belt payload |
|---|---:|---:|---:|
| Inclusion (16384, 0) | 768 B | 448 B | 832 B |
| Inclusion (16384, 8192) | 768 B | 448 B | 800 B |
| Inclusion (16384, 16383) | 768 B | 448 B | 64 B |
| Inclusion (5461, 0) | 800 B | 416 B | 576 B |
| Inclusion (5461, 5460) | 128 B | 192 B | 32 B |
| Consistency 16383 → 16384 | 2656 B | 480 B | 96 B |
| Consistency 5461 → 16384 | 1936 B | 480 B | 864 B |
| Consistency 4096 → 8192 | 388 B | 64 B | 768 B |

The verifier is unchanged. For these final-stop fixtures its deferred-mode medians range from 1.167 to 11.043 ms, compared with 0.458–6.208 microseconds for the RFC-shaped reference and 1.458–11.958 microseconds for the belt reference. The artifact records both forest modes separately. A favorable payload on one fixture does not offset these general verification and append costs.

Each deferred process services 68,133 columns and stops with 91 columns pending across seven jobs. It services at most nine columns in one append, as predicted for this height-eight schedule. At size 16,384 the eager and deferred forests retain 195,569 and 195,538 live group elements respectively, across 15,651 nodes. These are live-point counts, not allocated heap bytes or global peak storage. The corresponding hash archives contain 32,767 and 32,754 hashes. Every algorithm additionally retains 131,072 raw record bytes before vector overhead.

The shared parameter components include 2,274 quotient-table G1 points, 4,448 precomputed ordinary-update G1 points and 18,720 compressed bytes of input powers. These components are not a complete parameter payload count. Setup takes 1.708–1.789 seconds. Whole-process maximum resident sets are 61,636,608–62,980,096 bytes on the M4 Pro/macOS 26.6.2 host with Rust 1.98.1, including the comparison and timing state. No per-algorithm heap reduction follows from those process totals.

The construction now has an implemented deadline invariant and complete historical-query conformance. It retains the candidate's total-state asymptotic and pairing-based verification costs. Further scheduling alone cannot establish the requested combined theoretical and practical superiority; reducing the primitive cost and the verifier's work remains a separate construction problem.

To reproduce a final process with the public insecure fixture setup:

```sh
cargo build --locked --release --all-features --example deferred_forest
/usr/bin/time -l target/release/examples/deferred_forest 2600 16384
```

Repeat sequentially for seeds 2601 and 2602. Public seeds make the workload reproducible, not secure.
