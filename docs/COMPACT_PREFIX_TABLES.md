# Compact public prefix tables for the historical forest

Research date: 2026-09-10. The positional-log track now has an optional parameter representation with linear retained public tables per node width. It publishes the same checkpoints and proofs as the full-table forest. This reduces parameter storage; it does not add key non-membership or establish a SOTA result. The two objectives remain separated in [SCENARIOS.md](SCENARIOS.md).

## Polynomial identity and representation

For the integer evaluation domain `0,...,B-1`, write

```text
A(X) = product_(i=0..B-1) (X-i),
D_j = A'(j),
L_j(X) = A(X)/((X-j)D_j),
Z_m(X) = product_(i=0..m-1) (X-i),
P_m,j(X) = L_j(X)/Z_m(X), for 0<=m<=j<B.
```

These are polynomials: all roots of Z_m are roots of L_j for m<=j. For m<j,

```text
P_(m+1),j = (P_m,j - (D_m/D_j) P_m,m)/(j-m).
```

Subtracting the two rational expressions gives the factor `(j-m)/((X-j)(X-m))`, proving the identity before any evaluation at a setup secret. The full-table constructor already uses this recurrence to build successive rows. The new representation uses it to reconstruct successive entries of a column.

Retain row zero, `[L_j(tau)]_1` for all B positions, and the diagonal `[P_m,m(tau)]_1` for 1<=m<B. Row zero already contains P_0,0. This retains exactly **2B-1 G1 points**, instead of B(B+1)/2. Given the first entry of column j, each subsequent entry needs constant arithmetic with one retained diagonal point; its last entry is copied directly from the diagonal. A whole column costs O(j) arithmetic and O(j) temporary points. All denominators are public, nonzero differences of distinct domain elements or nonzero Lagrange derivatives.

The implementation is in [PrefixParameters](../src/algebraic/prefix.rs), exposed by `from_public_powers_compact` and [GeneralParameters::from_shared_powers_compact](../src/algebraic/general_log.rs). The existing constructors keep the full representation. No trapdoor is used for this conversion and no new dependency is added.

## Preserving unfinished historical queries

Reconstructing a column inside each prefix query would lose the desired query bound. Instead, [DeferredNode](../src/algebraic/prefix/deferred.rs) keeps a complete current column j before child j arrives. Its entries supply constant-time point access for every pending suffix correction. During the B witness services for that insertion, the node prepares column j+1, one additional entry per service. It seeds this next column with the already stored basis point. There are j+1<=B-1 remaining entries, so it is complete before those B services end. At that point it replaces the current column; a fully serviced full node releases both columns.

Induction starts with the single entry of column zero. Assuming column j is complete before publication, every pending query uses the same update point as the full table. The recurrence produces every next-column entry exactly, and the service count meets its deadline before the next child. The existing forest schedule services B columns between consecutive children, so it supplies this preparation budget without adding a second scheduling queue. This holds at arbitrary stopping times; queries perform no preparation and need no subsequent append.

For a fully serviced width-B node, the number of newly appended future-column entries is B(B-1)/2. Of these, B-1 are direct diagonal copies; the remaining (B-1)(B-2)/2 use the recurrence. This work is charged to append maintenance, including entries prepared before they are used. It is not free preprocessing hidden in a query bound.

At most two columns coexist, with at most 2B live points. They are grown as entries are generated, rather than reserving an entire large-width column when the forest is empty. A nonempty current node with r inserted children has at most 2r+1 live column points, or at most r during a pending final row. Completed nodes release them. Charging this to inserted children preserves O(n) auxiliary live points under the summable schedule. Vector capacities can exceed live lengths; they remain within the same asymptotic bound, not the exact point count. `retained_group_elements` includes this workspace; the new diagnostic counters scan the archive outside the claimed operation bounds.

The eager completed-child forest also works: it reconstructs one column per insertion, adding O(B) arithmetic to an already O(B) local insertion. Its historical completed-child queries still read retained suffix witnesses. The original active-child `GeneralLog` is different: a historical active value may require an arbitrary old column entry, which the compact fallback reconstructs in O(m) work for preserved prefix m. **The original active-child hierarchy does not inherit the forest's short-query bound from this representation.**

## Complete accounting

Let T_l be the number of records represented by a level-l child, with T_0=1. The [existing summable schedule](FOREST_RESEARCH.md) has `sum B_l/T_l=O(1)`, height `h=Theta(log log N)` and `sum B_l=O(N^(1/3))` along its capacity family. Record byte processing is additional.

| Operation or resource | Full prefix tables | Compact prefix tables |
|---|---:|---:|
| Retained prefix-update points at width B | B(B+1)/2 | 2B-1 |
| Parameter derivation at width B | O(B²) arithmetic | O(B²) arithmetic |
| Peak parameter derivation storage at width B | O(B²) | O(B) |
| Total retained prover parameters, ordinary cache disabled | O(N^(2/3)) | O(N^(1/3)) |
| Deferred append, amortized arithmetic | O(1) | O(1), larger constant |
| Deferred append, worst arithmetic | O(h) | O(h), larger constant |
| Current and arbitrary historical inclusion/consistency generation | O(h) | O(h) |
| Verification and proof elements | O(h) | O(h), identical values |
| Historical authentication state, excluding parameters/record bytes | O(n+h) | O(n+h), including column workspace |
| Client verifier parameters | O(h) | O(h), identical keys |
| Key absence, latest-by-key, complete key histories | No native short proof | No native short proof |

The scalar arrays, ordinary-update diagonal, divisor points and divisor-authentication witnesses are already linear in B. Keeping the two input public-power sequences also costs only O(max B_l) points. Thus the total compact retained parameter bound includes more than just the compressed prefix table. However, calling `precompute_opening_updates()` adds sum B_l² ordinary-update points and restores quadratic parameter storage. The claimed linear parameter bound requires that optional cache to be disabled.

With R raw record bytes, compact server storage is O(R+n+h+N^(1/3)), versus O(R+n+h+N^(2/3)) for full tables. When N=Theta(n), both are still O(R+n). This is a reduction in capacity-dependent parameters, not a sublinear archive. Setup arithmetic remains O(sum B_l²)=O(N^(2/3)); parameter generation and capacity growth must still be charged. The implementation remains limited to configured capacity, widths at most 256 and capacity fitting u64. The asymptotic statement describes the mathematical schedule family, not unbounded sizes executable by this laboratory build.

The worst append bound counts arithmetic. Existing `Vec` allocation, resizing and copying prevent a strict worst-case Rust running-time claim. Public table reconstruction uses a bounded number of field/group operations per service; fixing the security parameter makes this independent of B, not inexpensive in microseconds.

## Context compatibility and security scope

The parameter context previously hashed the entire triangular table encoding. Compact derivation preserves that exact byte string's hash by generating one row at a time, hashing its canonical encoding and discarding it. It retains the first row and extracts the diagonal. The canonical outer length, every row length including the final empty row, the linear-sized tail and the existing length framing are unchanged. A reusable row byte buffer avoids retaining a quadratic serialization buffer. This explains both the quadratic derivation work and linear peak state.

Every exposed compact point is one of the previous public points, and the complete table is publicly reconstructible. The same verifier accepts the same statements and proof values under the same context. This preserves the existing conditional [forest argument](FOREST_RESEARCH.md) and [security assumptions](ALGEBRAIC_SECURITY.md): authenticated correctly distributed independent setup sources, the stated two-source SBDH assumption, and the relevant framed-hash/hash-to-field binding assumptions. It supplies neither an unconditional unattackability theorem nor an independent implementation audit. The measurements use public seeded test secrets and provide no deployment setup.

## Conformance evidence

Five additional library tests check:

- All 713 prefix-table cells at widths 2, 4, 8, 16 and 32 against independent direct secret evaluation; compact columns and individual fallback entries match full tables. Independently serializing the original nested table reproduces the streamed context.
- All 16 binary width-four histories, both ordinary-cache modes and every available active-child boundary: 864 commitment, 3,456 opening and 2,016 suffix comparisons. This checks active-child correctness without asserting a fast fallback.
- All five service phases per insertion in those binary histories: 2,240 commitment, 3,200 opening and 5,440 suffix comparisons. Each service generates at most one future entry. Completed arrays match the full eager node, and retained-point differences equal column workspace.
- Every historical endpoint during 72 appends over four unequal schedules: 7,736 inclusion and 8,644 consistency comparisons against the full-table eager forest. Independent flat-basis root reconstruction also matches. After both logs and all prover parameters are dropped, 144 inclusion and 144 consistency proofs pass direct and randomized batched verification.
- A missing prepared-column entry is rejected before node mutation. Forest carry preflight also checks compact readiness, alongside the existing omitted-service-job regression.

These finite checks support the algebraic equivalence and implementation schedule; they do not prove the cryptographic assumptions.

All 72 all-feature tests pass in release mode on both Rust 1.98.1 and the declared minimum Rust 1.85.0. All 42 no-default-feature tests pass. Formatting and all-target/all-feature Clippy with warnings denied pass. A separate evidence review confirmed all eleven recorded source fingerprints and the documented setup/append statistics; all eighty local links across the updated entry documents resolve.

## Measurement protocol

The [Rust harness](../examples/compact_forest.rs) compares three deferred forests over identical records and shared public powers: full prefix tables without ordinary precomputation, compact prefix tables without it, and full tables with ordinary precomputation. The third case makes the existing practical acceleration's storage cost visible. All publish identical roots and proof values.

Three sequential processes use seeds 3000–3002, rotating setup and measurement order. Each scheme receives 16,384 eight-byte records. The schedule `[2,2,2,2,4,8,16,64]` has capacity 524,288. Five stops straddle carries and the final endpoint; queries include current first/middle/last records, old checkpoints, adjacent prefix consistency and arbitrary earlier endpoint pairs. No query-distribution assumption enters the complexity claim.

Append timings include retrieval of the maintained checkpoint. Query timings include historical checkpoint reconstruction. Diagnostic scans, proof comparison, serialization and destruction are outside those timers. Verification uses fresh private OS coins and is charged separately. Complete derived Rust Debug representations are compared in memory; retained fingerprints are conformance evidence, not a wire format or an offline cryptographic transcript.

The [Python collector](../benchmarks/collect_compact_forest.py) independently checks prefix-table counts, every measured service/workspace snapshot using the deadline equations, node allocation counts, and matching proof fingerprints. The artifact records raw timings, setup, point counts, source fingerprints and whole-process RSS. RSS includes all three parameter representations, the current forest and measurement data; it does not isolate per-scheme heap use.

The [retained artifact](../benchmarks/compact-forest-2026-09-10.json) records 98,304 checkpoint pair comparisons, 240 full proof pair comparisons and 360 successful measured verifications. All 45 snapshots match the independent scheduling arithmetic. The machine was an Apple M4 Pro / Mac16,11, running Rust 1.98.1 on macOS 26.6.2.

Each entry below is the median of the three per-process statistics. Append times are microseconds; derivation excludes shared public-power generation, which took 47.0–50.4 ms.

| Deferred parameter representation | Prefix points | Extra ordinary points | Derivation ms | Mean append µs | p99 append µs | Maximum append µs |
|---|---:|---:|---:|---:|---:|---:|
| Full, ordinary cache disabled | 2,274 | 0 | 838.553 | 967.546 | 2,039.500 | 2,849.667 |
| Compact, ordinary cache disabled | 192 | 0 | 837.476 | 983.384 | 2,165.708 | 3,327.416 |
| Full, ordinary cache enabled | 2,274 | 4,448 | 1,486.798 | 707.852 | 1,412.792 | 1,898.250 |

The prefix payload falls from 109,152 to 9,216 compressed bytes, saving 99,936 bytes in this schedule. Other parameter fields remain and are not included in those payload figures. The compact variant's median mean append is about 1.6% higher than full tables without ordinary precomputation; these three processes are not a statistical confidence guarantee. Ordinary precomputation still gives the best measured append time of these variants, with quadratic storage. No practical dominance follows from the parameter improvement.

At the final checkpoint, the compact forest has generated 18,034 future-column entries and retains 38 column-workspace points. Both uncached variants have serviced 68,133 witness columns and have 91 pending across the same schedule. They allocate 15,651 nodes. Retained live group counts are 195,538 for full tables and 195,576 for compact tables, exactly the 38-point workspace difference. These state counts exclude shared parameters, raw record bytes and metadata. The new node representation also contains space for two vector headers and a preparation counter, including in retained completed nodes; the point counts do not measure that overhead or establish a total-heap saving over the previous implementation.

Selected final-stop query-generation medians, in microseconds:

| Query | Full, no ordinary cache | Compact, no ordinary cache | Full, ordinary cache |
|---|---:|---:|---:|
| Current first record | 4.000 | 5.083 | 4.542 |
| Current middle record | 107.959 | 111.334 | 111.084 |
| Current last record | 708.625 | 702.750 | 710.875 |
| Adjacent consistency 16,383→16,384 | 1,445.792 | 1,414.875 | 1,429.916 |
| Historical consistency 4,096→8,192 | 6.292 | 5.792 | 5.541 |

The same witnesses and verifier are used throughout. Compact final-stop verification medians across the eight fixtures range from 1.191 to 11.032 ms; this work has not been eliminated by the parameter representation. Whole-process RSS is 42,795,008–44,204,032 bytes. The artifact retains every query fixture and all append samples; short timing differences are not a changed asymptotic query bound or a service-latency guarantee.

Reproduce on macOS:

```sh
cargo build --locked --release --features algebraic --example compact_forest
mkdir -p tmp
for seed in 3000 3001 3002; do
  /usr/bin/time -l target/release/examples/compact_forest "$seed" 16384 > "tmp/compact-forest-$seed.json" 2> "tmp/compact-forest-$seed.time"
done
python3 benchmarks/collect_compact_forest.py tmp tmp/compact-forest-reproduced.json
```

The Rust implementation does not require macOS; the collector's resource probes do. This representation addresses one positional-log storage cost. The key-transparency track still requires efficient index updates, arbitrary historical key queries and a charged proof of index/log correspondence before the two interfaces can be combined with matching guarantees.
