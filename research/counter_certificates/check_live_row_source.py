"""Public original-cut transition, query and substitution checks on the raw fixture."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import replace
import json

import check_selective_raw as raw
from check_retained_fifo_source import records
from live_row_epoch import BatchedProducer
from live_row_source import Producer, Reader, Suite
from live_row_transition import SignedHistory, Validated, prove
from rank_page_batches import Ed25519, MLDSA44


def rejects(call):
    try:
        call()
    except (ValueError, TypeError, AssertionError, IndexError, KeyError):
        return
    raise AssertionError("invalid evidence accepted")


def check(scheme, batched=False, *, archive_bands=None, every_record=False):
    suite = Suite(raw.example_suite(), 32)
    writer = (BatchedProducer if batched else Producer)(suite, raw.decode_labels,
                                                        archive_bands=archive_bands)
    independent = raw.Replay(suite.original, raw.decode_labels)
    cuts, blobs = [suite.genesis], records()
    public, secret = scheme.new_key()
    signatures = {}
    pending = []
    for i in range(len(blobs)+1):
        if every_record or i in (0, 1, 2, 8, 10, 16, 32, 55, 75, 76):
            if batched:
                writer.append_epoch(pending)
                pending.clear()
            cp = writer.publish()
            assert (cp.raw_root, cp.row_root, cp.events) == (independent.raw.root, independent.rows.root,
                                                             independent.events)
            assert cp.slots == len(independent.current) and cp.rows == independent.rows.count
            cuts.append(cp)
            signatures[cp.identity()] = scheme.sign(secret, cp.identity())
        if i < len(blobs):
            if batched:
                pending.append(blobs[i])
            else:
                writer.append(blobs[i])
            independent.append(blobs[i])
    del secret
    writer.detach()
    rejects(lambda: writer.append(blobs[0]))
    counts = Counter()
    verifier = Validated(suite, raw.decode_labels)
    reader = Reader(suite, SignedHistory(verifier, scheme, public, signatures))
    missing_origin = Reader(suite, SignedHistory(verifier, scheme, public, {}))
    labels = (b'hot', b'future-only', b'', b'\x00\xff', b'never')
    for endpoint, cp in enumerate(cuts[1:], 1):
        assert scheme.verify(public, cp.identity(), signatures[cp.identity()])
        forged_cp = replace(cp, flags=bytes(32))
        assert not scheme.verify(public, forged_cp.identity(), signatures[cp.identity()])
        rejects(lambda: verifier.require(cp))
        old = cuts[endpoint-1]
        proof = prove(writer, old, cp)
        verifier.extend(old, cp, proof)
        counts['adjacent_transitions'] += 1
        if proof.hints:
            changed = replace(proof, raws=(proof.raws[0]+b'x', *proof.raws[1:]))
            rejects(lambda: verifier.extend(old, cp, changed))
            rejects(lambda: verifier.extend(old, cp, replace(proof, hints=proof.hints[:-1])))
            rejects(lambda: verifier.extend(old, cp, replace(proof, old_rows=proof.old_rows[1:])))
            rejects(lambda: verifier.extend(old, cp, replace(proof, flags=replace(proof.flags, words=()))))
            if len(proof.hints) > 1:
                repeated = (proof.hints[1], *proof.hints[1:])
                swapped = (proof.hints[1], proof.hints[0], *proof.hints[2:])
                rejects(lambda: verifier.extend(old, cp, replace(proof, hints=repeated)))
                rejects(lambda: verifier.extend(old, cp, replace(proof, hints=swapped)))
            counts['tampered_nonempty_batches'] += 1
        for i in range(endpoint):
            older = cuts[i]
            independent_path = Validated(suite, raw.decode_labels)
            if i:
                independent_path.extend(suite.genesis, older, prove(writer, suite.genesis, older))
            independent_path.extend(older, cp, prove(writer, older, cp))
            counts['all_pairs'] += 1
        oracle = raw.expanded(blobs[:cp.raw_count], suite)
        for label in labels:
            key = raw.key_for(suite.config['mapper_id'], label)
            expected = oracle.get(key, [])
            latest = writer.latest(cp, key)
            assert missing_origin.latest(cp, key, latest) is None
            assert reader.latest(cp, key, latest) == (bool(expected), expected[-1] if expected else None)
            counts['latest'] += 1
            cut = cp.raw_count//2
            assert reader.suffix_absence(cp, key, cut, latest) == all(r['raw_position'] < cut for r in expected)
            for lo, hi in sorted({(0, 0), (0, cp.raw_count), (cut, cp.raw_count)}):
                proof_range = writer.range(cp, key, lo, hi)
                assert reader.range(cp, key, lo, hi, proof_range) == [
                    r for r in expected if lo <= r['raw_position'] < hi]
                counts['ranges'] += 1
                if proof_range['records']:
                    partial = dict(proof_range, records=proof_range['records'][1:])
                    assert reader.range(cp, key, lo, hi, partial) is None
                    counts['omitted_records'] += 1
            live = latest['head']['key']['row']['index']
            row = writer.row(live)
            obsolete = next((x for x in writer.versions[row['slot']] if x < live), None)
            if obsolete is not None:
                false = deepcopy(latest)
                false['head']['key'] = dict(row=writer.row_proof(cp, obsolete),
                                            flags=writer.flags.open(cp.flags, [obsolete]))
                assert reader.latest(cp, key, false) is None
                counts['authentic_stale_row_rejections'] += 1
        if cp.raw_count:
            r = cp.raw_count-1
            assert reader.positional(cp, r, writer.positional(cp, r)) == blobs[r]
        assert reader.extension(old, cp, writer.extension(old, cp)) is True
    assert counts['authentic_stale_row_rejections'] and counts['omitted_records']
    return dict(scheme=scheme.name.decode(), original_records=len(blobs), canonical_rows=cuts[-1].rows,
                slots=cuts[-1].slots, counts=dict(counts))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--ml-dsa', action='store_true')
    parser.add_argument('--batched', action='store_true')
    parser.add_argument('--archive-bands', type=int)
    parser.add_argument('--every-record', action='store_true')
    args = parser.parse_args()
    print(json.dumps(check(MLDSA44() if args.ml_dsa else Ed25519(), args.batched,
                           archive_bands=args.archive_bands, every_record=args.every_record),
                     sort_keys=True))
