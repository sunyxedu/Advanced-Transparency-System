# Delayed radix trees: obligations and mathematical argument

Local research, 2026-09-18. This argument is for independent review, not a
machine-checked proof or a novelty-priority claim. Binary MMB, ordinary
multiway Merkle hashing, and loopless reflected-radix Gray enumeration are
prior art. The construction here combines a specified radix delay schedule
with two short binary-MMB bagging layers. The native code instantiates only
radices two and three.

## Model and schedule

Positions start at zero; a checkpoint binds both its length and root.
Fix `b >= 2`. A height-h perfect mountain has `b^h` leaves. Its starting
position is a multiple of its size, and its internal node is computed at

```
delta_h = (b^(h-1)-1)/(b-1),                  h >= 1
birth(s,h) = s+b^h+delta_h.
```

This is a schedule for complete ordered trees, not overlapping skip-list
paths. The rightmost child's birth precedes the parent's birth by
`delta_h-delta_(h-1)=b^(h-2)` for `h>=2`; all children therefore exist.
For `z=(b-1)n+1`, a height-h event has

```
z = b^(h-1) [b(b-1)j+1],                    j >= 1.
```

Consequently `valuation_b(z)=h-1` and the nonzero unit digit is one. This
characterizes the event together with its first-birth lower bound, and
proves uniqueness at each source append. The standard focus-pointer Gray
generator supplies that valuation and unit digit with `b-1` transitions
per append. Its arrays and integer powers are initialized for a declared
capacity. Fixed b gives constant logical calendar work, with no scan over
the log's height. Ordinary integer division is an independent diagnostic,
not the claimed constant-work implementation.

Let `A_h` count all completed height-h nodes. Counting the aligned births gives

```
A_0(n)=n,
A_h(n)=max(0, floor((n-delta_h)/b^h)),        h >= 1,
c_h(n)=A_h(n)-b*A_(h+1)(n).
```

The forest has `c_h` surviving height-h mountains, in decreasing height
order. To verify this inductively, an append adds a leaf and changes at most
one other `A_h`. Its event replaces exactly b consecutive height-(h-1)
mountains by their parent. Child availability and the nonnegative counts
below ensure this replacement is possible. It preserves decreasing order
and covers precisely the first n positions.

For `h>=1`, put `v=b^h` and reduce `n-delta_h` modulo `bv` to obtain r.
Below the largest occupied height, the count is

```
c_h = b                    if 0 <= r < v/b,
c_h = 0                    if v/b <= r < v,
c_h = floor(r/v)           if v <= r < bv.
```

Clamping `A_h` to zero handles the unoccupied top; `c_0=n mod b`.
Thus `0<=c_h<=b`. If an interior `c_h` vanishes, reducing
`n-delta_(h-1)=(n-delta_h)+b^(h-2)` modulo `b^h` puts it outside
the zero interval for `c_(h-1)`. The h=1 case follows from `n mod b`.
There cannot be two consecutive missing heights below an occupied height.
Consecutive mountains therefore differ in height by at most two.

## Range stability and append cost

Split ranges at a height gap of two and immediately after a full run of b
equal heights. At a height-H event, the newly merged parent is followed by
a tail of length

```
delta_H = 1+b+...+b^(H-2).
```

The tail has one mountain of each height 0 through H-2, so it is one range.
Before that append it has the same mountains except the final leaf. The b
children to be merged end their range. Replacing them can remove that range
only when all its mountains were those children, in which case the new
parent can enter the range immediately to its left. The tail's boundary
stays: before the merge it follows a full b-run; afterwards its height gap
from the parent is two. Height-one events are the same argument with an
empty tail.

These facts give the online update used by `native/src/manager.rs`:

* At most one bottom join, on b children.
* At most two local input appends, after removing at most b old inputs.
* At most three outer range inputs replaced at the end of their stack.

A surviving old mountain never acquires a new left range boundary. A range
can disappear only after none of its old mountains survives. Its old
unchanged mountains are always a prefix of that range's input sequence.
This invariant matters for historical proofs, not just updating the root.

Let M be binary MMB on an ordered list of opaque subtree roots. Replace
each range's forward fold with M, and apply M once more to the range roots.
An M stack supports append, truncation and root lookup via the compiled
public program in `native/src/program.rs`. A stale register is reused only
for the same ordered immutable child identifiers. If its maximum joins
per input append is J, each source append uses at most `1+5J` internal
hashes, plus the record hash. Unmodified M has J<=5 from the published MMB
update algorithm. A fixed small flat-prefix threshold still gives J=O(1).
For the native 128-input threshold-eight program, J is explicitly reported;
finite inspection of that program is not a proof for unbounded parameters.

For capacity N and fixed b, public program size is O(log N), with
O(log N log log N) expected work for this straightforward compiler.
Retained manager buffers have the conservative bound O(log^2 N) words.
Every node and source checkpoint is materialized, for O(n) retained nodes
and constant-time historical-root lookup. Vec allocation growth is
amortized; the constant bound above concerns logical changes and hashes.

## Recency bounds

Let `r=n-i` and let h be the height of the mountain containing position i.
Its birth delay implies `r-1 >= delta_h` when `h>=1`. Thus, for all h,

```
h <= H(r) := 1+floor(log_b((b-1)(r-1)+1)).
```

There are at most `b(h+1)` mountains from this one through the right end:
at most b at each height no greater than h. Both its rank within its range
and its range's rank among the range roots satisfy this bound. The binary
MMB membership bound, applied to opaque inputs, is `2 floor(log2 rank)+3`
([MMB, Lemma 19](https://arxiv.org/abs/2511.13582)). Consequently the nested
tree's sibling count S and branch-hash count V satisfy

```
S <= (b-1)H(r) + 4 floor(log2(b(H(r)+1))) + 6,
V <=       H(r) + 4 floor(log2(b(H(r)+1))) + 6.
```

A flat-prefix threshold c adds a conservative `2c` to each bound. These
bounds are uniform over source contents, queried positions and lengths;
they do not assume recent or repeated queries. For b=3 the leading
coefficients relative to log2(r) are about 1.262 sibling hashes and 0.631
branch hashes. The binary nested candidate instead has coefficients one
and one. Neither uniformly dominates the other in proof bytes and CPU.
Higher-arity branch preimages and compression-block costs must be charged.

## Historical consistency

Let `d=n-m>0` and `K=2+floor(log_b d)`. Every event of height at least K
occurs in the same residue class modulo `b^(K-1)`: the delays agree modulo
that power and each subtree endpoint is divisible by it. Since
`b^(K-1)>d`, there is at most one such event in `(m,n]`.

Each endpoint has at most b mountains per height below K, hence O(bK) low
mountains. If there is no high event, all mountains of height at least K
are an unchanged forest prefix. At most the last range in that prefix is
partly affected; its unchanged old inputs form a prefix.

If the one high event has height H>K, its b children already existed at m:
the last child's birth is at least `b^(H-2)>=b^(K-1)>d` before the event.
Its lower tail at the event has one mountain at each height below H-1.
The tail band of heights K through H-2 is unchanged throughout `(m,n]`,
because no other event can change it. That band is one unbroken range
prefix. Above it, only the merged children's range (or its immediate left
neighbor if the range disappears) can be partly preserved. Therefore there
are at most two arbitrarily long unchanged inner prefixes, a prefix of
complete unchanged ranges, and O(bK) other old/new inputs. The case H=K
has only low children and is already covered by the low-mountain count.

Use the following elementary composition fact. If two M trees have opaque
input sequences PA and PB, sharing prefix P, they have a common ordered
cut of size O(|A|+|B|+1). Obtain the published incremental cut from M(P)
to each tree, refine their prefix pieces inside the same M(P), and open
the suffix inputs individually. Two cuts in one tree refine to at most
the sum of their sizes. Empty lists are handled directly. This uses
MMB's incremental theorem; it does not assert that PA is a prefix of PB.

Apply this fact first to the outer range trees, then to the at most two
partly preserved inner ranges. Open the O(bK) other inputs. The bottom
mountains are aligned perfect b-ary trees, whose intervals are laminar.
Old mountains can remain opaque in the refinement; the one new mountain
crossing the first-new-record boundary has height below K, unless it is
the high event whose entire input already existed at m. Opening the former
boundary adds O(bK) pieces; opening the latter uses its b old children.

This constructs a common ordered prefix cut of O(bK) summaries. For fixed b
it is O(log(d+1)), including a single append at arbitrarily large carries.
The native greedy common refinement can only be coarser. With no unary
nodes, its splits and both closing traversals take O(cut size) node visits.
The claim is about logical tree operations, with random access to retained
nodes; it is not an external-memory I/O theorem.

`python3 research/radix_delayed/coherence.py` checks the range-prefix
decomposition, recency inequalities and common cuts in 598 implicit
instances. They include first and later high births through height 1,024
for radices two through five, plus seeded random intervals. The largest
endpoint has 2,381 bits. The diagnostic also checks the three-range suffix
bound immediately before, at and after those births. At most two long
inner prefixes and at most eight cut summaries for the tested single
appends were observed. These finite maxima are not universal constants
asserted by the asymptotic argument. The results are retained in
`coherence-results.json`; no cryptographic computation at those lengths
is claimed.

## Security, size model and decision boundary

The [detached-verifier argument](native/README.md) uses ordinary collision
resistance of ordered, sized, domain-separated hash encodings. It covers
arbitrary accepted roots and opening transcripts, rather than assuming
the server followed the honest scheduler. Signatures, anti-equivocation,
key lookups and source-to-index correspondence are separate obligations.

In a word/hash model the history has O(n) nodes and proofs have the stated
numbers of summaries. In an unbounded bit model, node identifiers and sizes
cost O(log N) bits. With lambda-bit digests, this explicit archive costs
O(n(lambda+log N)) bits and a K-summary proof costs
O(K(lambda+log N)) bits. Mathematical heights and calendar state are not
free constants merely because the prototype restricts source lengths.

These results are not an asymptotic reduction below O(n) history storage or
below O(log r) single inclusion size. Any performance advantage needs a
fair measurement, and the compact MMB archive is a different storage/time
tradeoff from the retained-node comparator. Establishing a significant,
new research contribution requires more than finding a useful radix.
