# Spreading witness maintenance without delaying historical queries

Research date: 2026-09-10. This construction study starts from the update equations of the [completed-child forest](FOREST_RESEARCH.md). Its large worst-case carries come from eagerly updating a width-B witness row. The row can instead be materialized over later record appends while the new commitment is published immediately. A query to an unfinished entry applies one exact linear correction.

**This changes the maintenance/query tradeoff, not the proof system. It does not establish a general-log SOTA improvement.** This initial Rust experiment implements complete local node histories and checks queries before, during and after maintenance. Its local service timings are not full-log append timings. A subsequent [complete forest integration](DEFERRED_FOREST_RESEARCH.md) implements the scheduler and measures matched historical log operations. The derivation below distinguishes witness arithmetic from allocator and indexing costs.

## The one-delta invariant

Let L_j be the integer-domain Lagrange polynomial of a width-B node. After n completed children, its zero-padded polynomial is f_n. Appending value v at position j=n-1 gives

```text
f_n = f_(n-1) + v L_j.
```

The ordinary opening at i and the proper historical prefix quotient at m<n satisfy

```text
P_i,n = [(f_n-f_n(i))/(X-i)]_1
      = P_i,n-1 + v U_i,j,
U_i,j = [(L_j-indicator(i=j))/(X-i)]_1;

Q_m,n = [(f_n-f_m)/Z_m]_1
      = Q_m,n-1 + v V_m,j,
V_m,j = [L_j/Z_m]_1,          1 <= m <= j,
Z_m = product_(ell=0..m-1)(X-ell),
Q_m,m = 0.
```

Both update points are public and independent of v. The formulas are exact polynomial identities before evaluation at the hidden setup point. U has degree at most B-2; V has degree at most B-1-m. No inverse of the secret setup point or extra polynomial degree is introduced.

Suppose the preceding row is complete when v arrives. Publish `C_n=C_(n-1)+v[L_j]_1`, retain v and a cursor, and leave the new historical rows partly unmaterialized. For each new entry, either the completed point is present or its old point and the single public update above determine it. Advancing the cursor replaces this latter representation with the identical point.

This invariant is preserved by induction over the cursor. The first unpublished entries use the old working row; processed entries use the new historical row. They are never confused. Querying does not need to change the cursor, and every old completed row remains immutable. Thus stopping all future appends does **not** make the latest proof unavailable or allow pending deltas to accumulate through repeated queries.

## A bounded service step

Keep one full working ordinary-opening row until the node fills, as in the existing forest. Process columns i=0,...,B-1 in order. A service step:

1. Updates working ordinary entry i and copies it to the new historical row if i<n.
2. Updates proper-prefix entry m=i when 1<=i<n.

It uses at most two point scalar multiplications and a constant number of additions, normalizations and writes. The new child commitment needs one immediate scalar multiplication, separately from the service step. The first ordinary working row is grown from implicit zeros, so initialization does not fill B dummy points before service begins.

An unfinished ordinary entry costs one scalar multiplication to answer. An unfinished proper-prefix entry costs one scalar multiplication. Ready entries remain lookups. The same ordinary witness and prefix quotient are returned in every phase; there is no additional wire element, verifier equation, challenge or cryptographic assumption. A general difference of two cached prefix quotients can be formed using these same per-entry rules.

The previous row must finish before another child is inserted into the same node. A second pending insertion is rejected by the local API. It must not silently become an arbitrarily long delta chain. The following scheduling argument gives the condition under which a forest would never hit that rejection.

## Deadline and forest arithmetic

At level l, completed children arrive every `T_l=C[l-1]` record appends. A row needs B_l column services. Under the existing summable schedule, B_l<=T_l for every l>=1. Service one column on each record append, starting on the publication append. Its B_l services finish by that append plus B_l-1, strictly before the next child at plus T_l. At level zero, B_0=2 and T_0=1; service both columns immediately.

Only one job per level can therefore remain pending. Full nodes keep their final job until it completes; carrying their already published commitment to the parent does not force the final row to finish synchronously. The next node at that level does not receive its first child until the next period.

Maintain a list of active jobs rather than scanning every configured level on every append. Each active-list visit performs a column service. Each job enters and leaves the list once. Carry traversal and immediate commitment publication remain as in the existing forest.

For h configured levels this gives, in the group/field-operation accounting:

```text
worst witness-maintenance and commitment arithmetic per record: O(h),
total arithmetic over n records: O(n (1+sum_l B_l/T_l)),
                               hence O(n) for the summable schedule.
```

This removes the `max B_l` factor from the eager candidate's worst **arithmetic** burst, while retaining constant amortized arithmetic. At a stopping time there can be unfinished work; it is not charged as a free final flush. Queries use the one-delta representation instead. Each local proof entry still costs O(1) group operations, so the forest's O(h) proof-generation operation bound would survive, with larger concrete costs for affected queries.

This is not yet a full worst-case append theorem for the Rust forest. Its outer vectors can resize, and this standalone implementation also uses ordinary Rust allocation. Reserving capacity without initializing points avoids a linear group-element fill, but does not prove a bound for allocation latency or all memory copies. An integrated implementation needs explicit indexing/allocation accounting, an active-job scheduler and unchanged checkpoint reconstruction. Those obligations are not hidden behind the O(h) arithmetic result.

## Space and setup

The experiment represents Q_0,n by C_n and Q_n,n by the identity. A full node then has

```text
B+1 commitments + B(B+1)/2 ordinary points + B(B-1)/2 proper-prefix points
  = B^2+B+1 cached points.
```

Its eager control uses the same representation. This is not a claim that the existing forest archive has been converted to that count. During the final pending row, the working row can remain live alongside the partial final history, adding at most B temporary points relative to the fully materialized node. Pending values, cursors and job-list entries also count. These bounds preserve the forest's O(n+h) authentication-state asymptotic under the schedule, but not exact byte equality at intermediate times.

The public update tables have B^2 ordinary G1 points and B(B-1)/2 proper-prefix G1 points. They are already permitted by the existing precomputed-update option's asymptotic budget. Lagrange points, powers and divisor verification parameters are separate. The setup cost is paid before node operation, and the experiment retains coefficient material for independent controls.

## Rust scope and checks

The [Rust example](../benchmarks/recursive-compiler/examples/deferred_witnesses.rs) independently derives public update points, then implements publication, one-column service, immediate queries and an eager control. The eager control normalizes the entire witness row in one batch; deferred service normalizes individual points. It must pay for that arithmetic difference.

The first test enumerates all 16 binary width-four histories. At every service phase, including before any service, it checks every available historical position and prefix against independent coefficient interpolation and division: 3,200 witness comparisons. This includes zero values, cancellation, the final full node and already completed older rows. The second test checks queries without service, rejection of overlapping pending updates without commitment mutation, invalid positions/ranges, a full node, and idle service.

The benchmark uses widths 16 and 64. Each new commitment and newest ordinary opening is also checked against an independent coefficient polynomial. Before maintenance, the pending ordinary and proper-prefix pairing equations are checked. Mid-service queries match the eager control; all completed rows and working rows match exactly. Setup uses public fixture seeds and is unsuitable for deployment. The local arithmetic predicate does not audit untrusted wire decoding or compose a complete log security game.

The [evidence artifact](../benchmarks/deferred-witnesses-2026-09-10.json) records all measurements and their limits. That local-node experiment left the root library, earlier experimental implementations and locked dependencies unchanged; the subsequent integration is documented separately.

## Measurement boundaries and remaining work

An eager sample measures publication plus complete row construction. A deferred service sample measures one column; its first sample also charges the separately measured publication. That sum is not a contiguous full-record append measurement. The local node can be embedded at period B^2, which satisfies its deadline, but the experiment does not time intervening idle records or the other forest levels.

The two-query timer requests the newest occupied ordinary opening and the prefix of length floor(n/2). It compares the pending answers with ready lookups. It excludes proof encoding and verification. The eager control runs first, host load is uncontrolled, and no confidence interval or service-level latency guarantee is inferred. Every sample remains in the artifact.

Three sequential final processes use seeds 2500–2502, reversing the width order in the middle process. The following peak columns are medians of the three process maxima. Total columns are medians of each process's summed maintenance samples. All quantities are milliseconds and concern one local node only.

| Width | Eager publication/row peak | Deferred nonidle service peak | Eager total | Deferred total |
|---:|---:|---:|---:|---:|
| 16 | 3.074 | 0.282 | 36.996 | 38.449 |
| 64 | 13.112 | 0.438 | 591.953 | 632.917 |

The smaller slices coexist with higher total time, consistent with individual rather than batched normalization and added service bookkeeping. The 240 node publications produce 13,056 column-service samples. Each implementation performs 19,464 witness-update scalar multiplications and 240 immediate commitment multiplications across these fixtures; queries, controls and setup are separate work.

Pending two-query medians are 190.958 microseconds at width 16 and 197.000 microseconds at width 64. Ready hot-memory call medians are about 0.042 microseconds, near timer/call overhead; they are not database latency estimates and should not be turned into a precise speed ratio. The timed returned points pass through `black_box`. Two preliminary processes without that timing precaution are preserved separately and excluded from this table.

All 1,200 query-result comparisons, 240 independent commitment checks, 240 independent ordinary-opening checks, 240 ordinary pairing checks and 234 proper-prefix pairing checks pass. All 240 completed historical versions match the eager ordinary/prefix/working state. The two unit tests, Clippy with warnings denied, Rust 1.85 checking and formatting pass.

Public setup takes 116.99–120.64 ms at width 16 and 3.444–3.452 seconds at width 64. Whole-process maximum resident sets are 6,012,928–6,160,384 bytes, including both nodes, parameters, coefficient controls, validation and timing arrays. The M4 Pro/Rust 1.98.1 environment and existing arkworks 0.5 dependencies are unchanged. These setup and process-memory costs do not isolate a production server's allocation behavior.

The principal tradeoff is unavoidable in this implementation: a query to an unfinished entry performs arithmetic that the eager archive has already paid for. The construction improves the distribution of maintenance work; it does not reduce total witness-update work or accelerate the verifier. The [follow-up](DEFERRED_FOREST_RESEARCH.md) now supplies full scheduler integration and a matched general-log comparison. The combined SOTA objective and existing security obligations remain open.
