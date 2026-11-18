"""Check causal four-stage publication and replay source evidence against independent CT pins."""

import json
from dataclasses import replace
from hashlib import sha256

from check_rfc_catalog_argument import frame, oracle
from once_certified_prefix import (LivePrefix, Receipt, Stage, batch_counts, join_claim,
                                   verify_cover)
from packed_digit_runs import require
from rfc_catalog_query import Query
from rfc_posting_state import GENESIS, PostingIndex, verify_read, verify_step


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('expected rejection')


def word(i):
    return sha256(i.to_bytes(8, 'big')).digest()


def costs():
    checks = 0
    for block in (1, 2, 4, 8, 32, 128, 1024):
        counted = [0]*4

        def source(claim, witness):
            counted[0] += 1
            return b'size counter'

        def aggregate(claim, pieces):
            counted[claim.stage] += len(pieces)
            return b'size counter'

        archive = LivePrefix(block, word(0), source, aggregate)
        for n in range(1025):
            assert tuple(counted) == batch_counts(n, block)
            assert len(archive.atoms) == n % block and len(archive.full_blocks) == n // block
            assert len(archive.locals) == (n % block).bit_count()
            assert len(archive.block_peaks) == (n // block).bit_count()
            verify_cover(block, word(0), n, word(n), archive.open(), lambda c, p: None)
            archive.advance(word(n+1), None)
            checks += 1
    return checks


def replay(claim, proof):
    if claim.stage is Stage.STEP:
        before, raw, step = proof
        require(claim.start == before.end and claim.stop == before.end+1
                and claim.before == before.digest()
                and claim.after == verify_step(before, raw, step).digest(), 'source replay')
    else:
        require(join_claim(claim.stage, proof) == claim, 'aggregation replay')
        for child in proof:
            replay(child.claim, child.proof)


def old_queries():
    logs = PostingIndex()
    chunks = [([7, 2, 7], b'a'), ([], b'b'), ([0, 7], b''), ([2], b'x'), ([3, 9], b'x')]
    inputs = [(frame(keys, payload+bytes([n])), keys)
              for n, (keys, payload) in enumerate(chunks*5)]
    pending = {(Stage.LOCAL, 7), (Stage.BLOCKS, 12), (Stage.PREFIX, 20)}

    def aggregate(claim, children):
        if (claim.stage, claim.stop) in pending:
            pending.remove((claim.stage, claim.stop))
            raise ValueError('interrupted proving job')
        return tuple(children)

    receipts = LivePrefix(4, GENESIS.digest(), lambda c, w: w, aggregate)
    reads = failed = 0
    for i, (raw, _) in enumerate(inputs):
        before = logs.state
        step = logs.append(raw)
        witness = (before, raw, step)
        saved = receipts.open()
        if any(t == i+1 for _, t in pending):
            rejected(lambda: receipts.advance(logs.state.digest(), witness))
            assert receipts.open() == saved and receipts.end == i and receipts.state == before.digest()
            failed += 1
        receipts.advance(logs.state.digest(), witness)
        pieces = receipts.open()
        verify = lambda parts: verify_cover(4, GENESIS.digest(), i+1, logs.state.digest(), parts, replay)
        verify(pieces)
        rejected(lambda: verify(pieces[:-1]))
        victim = pieces[-1]
        rejected(lambda: verify(pieces[:-1]+(replace(victim, claim=replace(victim.claim, after=bytes(32))),)))
        if victim.claim.stage is Stage.LOCAL and victim.claim.stop-victim.claim.start > 1:
            rejected(lambda: verify(pieces[:-1]+(Receipt(victim.claim, tuple(reversed(victim.proof))),)))
        for pin in {0, i//2, i, i+1}:
            root = oracle([v for v, _ in inputs[:pin]])[:32]
            for key in (7, 8):
                for latest in (False, True):
                    q = Query(key, 0, pin, latest)
                    expected = tuple((j, inputs[j][0]) for j in range(pin) if key in inputs[j][1])
                    assert verify_read(logs.state, pin, root, q, logs.read(pin, q)) == (
                        expected[-1:] if latest else expected)
                    reads += 1
    assert not pending
    return reads, failed


if __name__ == '__main__':
    reads, failed = old_queries()
    print(json.dumps(dict(schedule_cuts=costs(), replayed_reads=reads, failed_jobs_retried=failed)))
