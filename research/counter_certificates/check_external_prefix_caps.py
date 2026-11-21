"""Exercise external challenges, state links and rebuilt false full-disclosure attestations."""

from hashlib import sha256
import json

import external_prefix_caps as caps
from packed_digit_runs import require


def rejected(call, *args):
    try:
        call(*args)
    except (ValueError, TypeError):
        return
    raise AssertionError("accepted an inconsistent prefix")


def after(before, record):
    return caps.hashed(b"RECORD01", before, record)


def check_atom(span, body):
    require(after(span.before, body) == span.after, "incorrect raw record transition")


def test():
    ctx = sha256(b"external prefix fixture 1").digest()
    initial = sha256(b"empty raw record log").digest()
    arc = caps.Archive(ctx, initial)
    state = initial
    reads = bad = spans = 0
    historical = {}
    for i in range(1, 130):
        record = bytes(range(i % 71))+i.to_bytes(2, "big")
        state = after(state, record)
        arc.append(state, record)
        packet = arc.publish()
        calls = []
        def external(tag, *parts):
            calls.append(tag)
            return caps.coins(tag, *parts)
        seen = []
        def local(span, body):
            seen.append(span.lo)
            check_atom(span, body)
        assert caps.verify(ctx, initial, i, packet, local, oracle=external) == state
        assert calls == [b"CAPLOWR1"]*i.bit_count() + [b"CAPCOVR1", b"CAPDONE1"]
        assert seen == list(range(i))
        historical[i] = state, packet
        reads += len(seen)
        spans += i.bit_count()

    # Verify again after the writer and its cached material are gone.
    del arc
    for i, (state, packet) in historical.items():
        assert caps.verify(ctx, initial, i, packet, check_atom) == state
    n = 15
    state, packet = historical[n]
    headers, final_root, final_opening = caps.decode(packet)
    for changed in ([headers[1:], final_root, final_opening],
                    [headers[:-1]+[headers[0]], final_root, final_opening],
                    [headers[::-1], final_root, final_opening],
                    [headers, caps.hashed(b"wrong"), final_opening]):
        rejected(caps.verify, ctx, initial, n, caps.encode(changed), check_atom)
        bad += 1
    rejected(caps.verify, ctx, initial, n+1, packet, check_atom)
    rejected(caps.verify, caps.hashed(b"other policy"), initial, n, packet, check_atom)
    bad += 2

    # Rebuild every enclosing terminal hash around an arbitrary internal challenge.
    # The external digest must still bind the exact list computed by the reader.
    rows = [caps.Header.parse(data) for data in headers]
    span, _, root, seed = caps.public_cover(ctx, rows, caps.coins)
    forged_body = caps.decode(final_opening[0])
    forged_body[0][0][1] = caps.hashed(b"chosen lower challenge")
    public = caps.hashed(b"CAPTINS1", ctx, span.wire(), root, seed)
    word = caps.FullWord.make(b"T", public, caps.encode(forged_body))
    lane = caps.coins(b"CAPDONE1", public, word.root)[0] & 1
    rejected(caps.verify, ctx, initial, n, caps.encode([headers, word.root, word.open(lane)]), check_atom)
    bad += 1

    # Accepting raw witness and actual semantic transition are checked even if the
    # adversary creates every commitment and all challenge responses from scratch.
    false = caps.Archive(ctx, initial)
    false.append(after(initial, b"legitimate raw event"), b"substituted raw event")
    rejected(caps.verify, ctx, initial, 1, false.publish(), check_atom)
    bad += 1
    return dict(prefixes=len(historical), group_headers=spans,
                consecutive_atom_checks=reads, adversarial_rejections=bad,
                proof_backend="full-disclosure deterministic relation")


if __name__ == "__main__":
    print(json.dumps(test(), sort_keys=True))
