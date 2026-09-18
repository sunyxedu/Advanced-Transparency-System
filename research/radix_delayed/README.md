# Delayed radix mountains: an exact structural screen

Research checkpoint, 2026-09-18. This is a candidate for an ordered,
append-only transparency log, including arbitrary historical inclusion and
prefix queries. It is not a deployed backend or a demonstrated SOTA result.
There are no pairings, trusted setup, or algebraic commitments in this model.
The model checks tree shapes, not cryptographic implementations or timings.

The binary starting point is Cevallos, Hambrock and Stewart's
[Merkle Mountain Belts](https://arxiv.org/abs/2511.13582). Changing a Merkle
tree's arity and using a loopless Gray counter are established techniques;
this checkpoint makes no novelty claim for either. The questions under study
are the delayed schedule's range boundaries, persistent history costs, and
whether nesting short MMBs preserves efficient historical prefix proofs.

## The specified schedule

Fix an integer radix `b >= 2`. A perfect subtree with `b^h` leaves, beginning
at an aligned position `s`, is merged at source length

```
delta(h) = (b^(h-1) - 1) / (b - 1),  h >= 1
birth(s,h) = s + b^h + delta(h).
```

Leaves are available at length `s+1`. Child availability follows because
`delta(h-1) <= delta(h)`. At time `n`, let `z=(b-1)n+1`, `k=valuation_b(z)`,
and `u=(z/b^k) mod b`. The only possible internal merge has height `h=k+1`;
it occurs when `u=1` and `n >= b^h+delta(h)`. Its starting position is
`n-delta(h)-b^h`. This proves that each source append schedules at most one
bottom merge. A bottom merge still hashes `b` children and is only constant
work when `b` is fixed.

The direct historical formula uses

```
A_0(n) = n
A_h(n) = max(0, floor((n-delta(h))/b^h)),  h >= 1
c_h(n) = A_h(n) - b A_(h+1)(n).
```

There are `c_h` surviving mountains of height `h`, in decreasing height order.
The counts are between zero and `b`; adjacent missing heights do not occur.
Ranges are split after a full run of `b` equal heights or a height gap of two.
At `b=2`, this recovers the published MMB mountain and range topology.

Two bagging choices are screened: the original forward folds (`flat`) and
binary MMBs within and across ranges (`nested`). The latter optionally uses
forward folds for at most eight inputs. These are ordinary ordered trees,
with no shared positional interpretation across different paths.

`GrayEvents` implements a standard reflected-radix focus-pointer counter.
After initialization, `b-1` constant-work transitions per source append
produce the valuation and unit digit above. The direct division-based
formula independently checks that event generator. Preallocated capacity,
integer word width, and allocation costs remain implementation concerns.
For background on loopless reflected-radix enumeration see
[Herter and Rote](https://arxiv.org/abs/1604.06707).

## Current evidence and limits

Run from the repository root with Python 3.10 or later:

```
python3 research/radix_delayed/model.py
python3 research/radix_delayed/model.py report
```

The first command checks radices 2, 3, 4 and 5 through 8,192 appends against
an independent explicit forest update. It also checks the binary MMB
specialization, path costs, and every historical pair through length 128
for three radices and both bagging choices. These are exact arithmetic tests,
not a security reduction or an asymptotic proof inferred from testing.

The second command reproduces `results.json`: fourteen structural profiles
at lengths 4,096 and 65,536. At length 65,536:

| Shape | Distinct nodes across all roots | Mean sibling hashes | Mean branch hashes |
| --- | ---: | ---: | ---: |
| Binary MMB | 269,970 | 28.5001 | 28.5001 |
| Binary nested, threshold 8 | 272,092 | 19.9956 | 19.9956 |
| Ternary flat | 235,188 | 21.8288 | 13.0732 |
| Ternary nested, threshold 8 | 249,429 | 21.4069 | 12.6513 |

The node column is the union of all complete historical trees, including
leaves. It assumes ideal structural interning. It does not count digest
width, child pointers, checkpoint roots, allocator overhead, or the cost of
discovering reuse online. Compact MMB archives that reconstruct bagging
nodes must also be compared before claiming a storage improvement.
One selected length is not a representative performance benchmark.

A mountain containing a record at distance `r=n-i` from the tip satisfies
`b^(h-1) <= (b-1)(r-1)+1`. This controls its height. A full recency bound
also has to charge both bagging layers. Likewise, small historical cuts in
the tests do not establish an `O(log(d+1))` prefix theorem. A bounded online
range updater, a proof of historical coherence, a detached verifier, and
fair native measurements are the next gates. The subsequent
[native checkpoint](native/README.md) implements the bounded updater and
detached verifier and compares them with independent SHA-384 fixtures.
The [mathematical argument](THEORY.md) and `coherence.py` examine the
historical guarantee, including very large implicit endpoints. The
[75 native measurements](MEASUREMENTS.md) show reduced append, retained
payload and historical verification costs for the ternary nested candidate,
but larger historical proofs and some query regressions. The SOTA goal
remains open. No concrete cryptographic security level or post-quantum
signature scheme is established here.
