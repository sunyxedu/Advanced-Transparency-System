"""Cross-check old row vectors, folded frontiers and detached original proofs."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from random import Random

from coarse_rank_streaming import WordSpool
from coarse_rank_summaries import SummaryProfile, SummaryTape, StreamingSummaryTape, read
from coarse_rank_tape import Profile, Tape, read as baseline_read


def rejects(call):
    try:
        call()
    except (ValueError, AssertionError, TypeError, IndexError):
        return
    raise AssertionError('accepted invalid summary witness')


def alter(proof, depth, **fields):
    levels = list(proof.levels)
    levels[depth] = replace(levels[depth], **fields)
    return replace(proof, levels=tuple(levels))


def check():
    counts, comparisons = Counter(), []
    for width,bits,g,u,k in ((8,2,4,2,2), (9,3,8,4,2), (8,2,1,1,3)):
        ctx = sha256(b'row summary correctness').digest()
        p = SummaryProfile(ctx,width,bits,g,u,k)
        a, signed = SummaryTape(p), StreamingSummaryTape(p, WordSpool())
        old = Tape(Profile(ctx,width,bits,g,u,k))
        rows, pins, rng = [], [], Random(809)
        for i in range(189):
            slots = a.positions.slots
            slot = slots if i % 4 == 0 else rng.choice((0, slots-1, rng.randrange(slots)))
            rows.append(slot)
            for index in (a,signed,old):
                index.append(slot)
            assert a.pin() == signed.pin()
            if i < 22 or i % 8 == 3 or i == 188:
                pins.append((a.pin(),old.pin()))
        terminal = a.pin()
        assert all(x.blocks is None and x.anchors is None for level in signed.summaries.levels for x in level)
        assert all(blob[:1] in (b'F',b'V') for blob in a.store.items)
        assert sum(len(x.anchors) for level in a.summaries.levels for x in level) == terminal.items-terminal.rows
        a.detach()
        old.detach()
        tally = Counter()
        for pin,old_pin in pins:
            counts['original_cuts'] += 1
            for slot in sorted({0,pin.slots//2,pin.slots-1}):
                expected = max(i for i in range(pin.rows) if rows[i] == slot)
                new_proof = a.prove(pin,slot)
                old_proof = old.prove(old_pin,slot)
                assert read(p,pin,slot,new_proof) == baseline_read(old.p,old_pin,slot,old_proof) == expected
                counts['matched_original_queries'] += 1
                old_paths = 1+sum(bool(s.dense)+len(s.catalogs)+bool(s.last_base)+len(s.tail) for s in old_proof.levels)
                new_paths = 1+sum(bool(s.closed)+bool(s.tail) for s in new_proof.levels)
                assert new_paths <= 2*p.depth+1
                tally['new_outer_paths'] += new_paths
                tally['earlier_outer_paths'] += old_paths
                tally['queries'] += 1
                for d,step in enumerate(new_proof.levels):
                    if step.tail:
                        counts['one_terminal_row_openings'] += 1
                        seen = step.tail.posting.entry.fields[1]
                        fields = step.tail.fields
                        vals = tuple(fields[j][0] for j in range(p.depth))
                        end = step.tail.posting.entry.fields[0]+1
                        for j,x in enumerate(vals):
                            pre = p.prefix(seen,j)
                            source = [p.prefix(v,j+1)%p.radix for v in rows[:end] if p.prefix(v,j)==pre]
                            n = len(source)%p.group
                            packed = sum(v << (h*bits) for h,v in enumerate(source[-n:])) if n else 0
                            assert fields[j] == (len(source),packed)
                            counts['scalar_tail_fields'] += 1
                        if vals[d]>1 and counts['genuine_stale_terminal'] < 24:
                            earlier = a.positions.ordinal(d,p.prefix(slot,d),vals[d]-2)
                            stale = a.vector_proof(pin,earlier)
                            rejects(lambda: read(p,pin,slot,alter(new_proof,d,tail=stale)))
                            counts['genuine_stale_terminal'] += 1
                        if counts['altered_vector'] < 15:
                            changed = list(fields)
                            x,word = changed[d]
                            changed[d] = x,word^1
                            forged = replace(step.tail,fields=tuple(changed))
                            rejects(lambda: read(p,pin,slot,alter(new_proof,d,tail=forged)))
                            counts['altered_vector'] += 1
                    if step.closed:
                        closed = step.closed
                        if closed.dense:
                            counts['dense_frontiers'] += 1
                        counts['folded_catalog_roots'] += len(closed.catalogs)
                        if closed.catalogs and counts['missing_folded_root'] < 16:
                            hole = replace(closed,catalogs=closed.catalogs[1:])
                            rejects(lambda: read(p,pin,slot,alter(new_proof,d,closed=hole)))
                            counts['missing_folded_root'] += 1
                        if len(closed.catalogs)>=2 and counts['reordered_catalogs'] < 12:
                            shuffled = replace(closed,catalogs=tuple(reversed(closed.catalogs)))
                            rejects(lambda: read(p,pin,slot,alter(new_proof,d,closed=shuffled)))
                            counts['reordered_catalogs'] += 1
                        depth,prefix,z = closed.anchor.entry.fields
                        if z>g and counts['genuine_wrong_frontier'] < 16:
                            older = a.summaries.levels[d][prefix].anchors[z//g-2]
                            swapped = replace(closed,anchor=a.opening(pin,older))
                            rejects(lambda: read(p,pin,slot,alter(new_proof,d,closed=swapped)))
                            counts['genuine_wrong_frontier'] += 1
                if pin != terminal and counts['future_original_proof'] < 8:
                    future = a.prove(terminal,slot)
                    rejects(lambda: read(p,pin,slot,future))
                    counts['future_original_proof'] += 1
        comparisons.append(dict(group=g, digit_bits=bits, **tally))
    assert all(counts[k] for k in ('genuine_stale_terminal','altered_vector','missing_folded_root',
                                  'reordered_catalogs','genuine_wrong_frontier','dense_frontiers'))
    return dict(counts=dict(counts), outer_inclusions=comparisons, timing_run=False, complete_sota_confirmed=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
