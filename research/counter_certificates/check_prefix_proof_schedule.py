"""Check the bounded-depth schedule with explicit, uncompressed raw transitions."""

from collections import Counter
from dataclasses import dataclass, replace
import json
from unittest import TestCase

import check_selective_raw as raw
from check_live_row_source import rejects
from check_retained_fifo_source import records
from live_row_source import Producer, Reader, Suite
from live_row_transition import SignedHistory, Validated, prove
from prefix_proof_schedule import Layer, Piece, PrefixArchive, Profile, Span
from rank_page_batches import MLDSA44


@dataclass(frozen=True)
class SourceProof:
    old: object
    new: object
    transition: object


def read(profile, suite, target, pieces):
    validated = Validated(suite, raw.decode_labels)
    head = suite.genesis

    def check(expected, supplied):
        nonlocal head
        if type(supplied) is not tuple or len(expected) != len(supplied):
            raise ValueError("wrong number of intervals")
        for span, piece in zip(expected, supplied):
            if type(piece) is not Piece or piece.span != span:
                raise ValueError("wrong interval profile")
            if span.layer is Layer.SOURCE:
                item = piece.proof
                if (type(item) is not SourceProof or item.old != head or
                        (item.old.sequence, item.new.sequence) != (span.start, span.stop)):
                    raise ValueError("disconnected source state")
                validated.extend(item.old, item.new, item.transition)
                head = item.new
            else:
                check(tuple(profile.children(span)), piece.proof)

    suite.check(target)
    check(tuple(profile.cover(target.sequence)), pieces)
    if head != target:
        raise ValueError("wrong original endpoint")
    return validated


def counted(n, block):
    profile = Profile(block)
    counts = Counter()

    def direct(span):
        counts["source_jobs"] += 1
        counts["ticks"] += span.stop-span.start

    def aggregate(span, children):
        assert tuple(child.span for child in children) == tuple(profile.children(span))
        counts[span.layer] += len(children)

    archive = PrefixArchive(profile, direct, aggregate)
    for stop in range(1, n+1):
        archive.advance()
        assert len(archive.peaks) == (stop//block).bit_count()
    for stop in range(n+1):
        proof = archive.open(stop)
        end = 0
        for piece in proof:
            assert piece.span.start == end < piece.span.stop <= stop
            end = piece.span.stop
        assert end == stop and len(proof) <= block.bit_length()
    middle, cap = Layer.BLOCKS, Layer.PREFIX
    m = n//block
    local_work = n + sum((1 << (j-1))*(n >> j) for j in range(1, block.bit_length()))
    block_work = m + sum((1 << (j-1))*(m >> j) for j in range(1, m.bit_length()))
    assert counts["source_jobs"] == n and counts["ticks"] == local_work
    assert counts[middle] == block_work-(m+1)//2
    assert counts[cap] == sum(j.bit_count() for j in range(1, m+1))-m.bit_length()


def retry():
    profile = Profile(2)
    failures = {Span(Layer.BLOCKS, 0, 4), Span(Layer.PREFIX, 0, 6)}

    def aggregate(span, children):
        if span in failures:
            failures.remove(span)
            raise RuntimeError("test interruption")
        return tuple(children)

    archive = PrefixArchive(profile, lambda span: span, aggregate)
    checks = TestCase()
    for stop in range(1, 10):
        if stop in (4, 6):
            previous = tuple(archive.open(t) for t in range(stop))
            with checks.assertRaises(RuntimeError):
                archive.advance()
            assert len(archive.locals) == stop-1
            assert tuple(archive.open(t) for t in range(stop)) == previous
            with checks.assertRaises(ValueError):
                archive.open(stop)
        archive.advance()
    assert not failures


def signed():
    suite = Suite(raw.example_suite(), 32)
    writer = Producer(suite, raw.decode_labels, archive_bands=3)
    cuts = [suite.genesis]
    profile = Profile(4)

    def direct(span):
        old, new = cuts[span.start], cuts[span.stop]
        return SourceProof(old, new, prove(writer, old, new))

    archive = PrefixArchive(profile, direct, lambda span, children: children)
    scheme = MLDSA44()
    public, private = scheme.new_key()
    signatures = {}
    blobs = records()
    for i, blob in enumerate(blobs):
        if i in (0, 9, 32):
            cuts.append(writer.publish())
            signatures[cuts[-1].identity()] = scheme.sign(private, cuts[-1].identity())
            archive.advance()
        writer.append(blob)
        cuts.append(writer.publish())
        signatures[cuts[-1].identity()] = scheme.sign(private, cuts[-1].identity())
        archive.advance()
    del private
    writer.detach()
    stats = Counter()
    for stop, cp in enumerate(cuts):
        proof = archive.open(stop)
        valid = read(profile, suite, cp, proof)
        signed_history = SignedHistory(valid, scheme, public, signatures)
        reader = Reader(suite, signed_history)
        signed_history.require(cp)
        label = b'hot' if stop % 2 else b'absent'
        key = raw.key_for(suite.config['mapper_id'], label)
        oracle = raw.expanded(blobs[:cp.raw_count], suite).get(key, [])
        assert reader.latest(cp, key, writer.latest(cp, key)) == (bool(oracle), oracle[-1] if oracle else None)
        stats["original_cuts"] += 1
        if proof:
            rejects(lambda: read(profile, suite, cp, proof[1:]))
            rejects(lambda: read(profile, suite, cp, proof+(proof[-1],)))
            rejects(lambda: read(profile, suite, replace(cp, row_root=bytes(32)), proof))
            if len(proof) > 1:
                rejects(lambda: read(profile, suite, cp, tuple(reversed(proof))))
        if proof and proof[0].span.layer is Layer.PREFIX:
            part = proof[0]
            rejects(lambda: read(profile, suite, cp,
                                 (replace(part, proof=tuple(reversed(part.proof))), *proof[1:])))
            stats["cap_reorder_rejections"] += 1
    # A real transition for a different pair of valid source states cannot fill this job.
    pieces = archive.open(2)
    swapped = replace(pieces[0], proof=archive.locals[2].proof)
    rejects(lambda: read(profile, suite, cuts[2], (swapped,)))
    return dict(stats)


if __name__ == "__main__":
    cases = [(n, b) for n in (0, 1, 2, 3, 13, 32, 67, 129, 256, 513)
             for b in (1, 2, 4, 8, 32, 128, 1024)]
    for args in cases:
        counted(*args)
    retry()
    print(json.dumps(dict(profiles=len(cases), checked_prefixes=sum(n+1 for n, _ in cases),
                          signed_replay=signed()), sort_keys=True))
