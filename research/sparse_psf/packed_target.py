"""Stable bit-plane targets and framed prehashing; finite diagnostic, NOT crypto.

The word path has no scalar coefficient decoding, sort, popcount or gather.
SHA-256 and 64-bit frame lengths only implement the finite test interface.
"""

from hashlib import sha256


def route(words, value, moving, shift):
    selected = words.op('and', value, moving)
    return words.op('or', words.op('xor', value, selected),
                    words.op('right', selected, shift))


def compact_schedule(words, valid, active):
    """Return stable left-packing moves and retained length for one word."""
    if valid & ~active or active > words.full or active < 0:
        raise ValueError("invalid active lanes")
    # An exclusive prefix count of holes, in log(w)+1 bit planes.
    width = words.width.bit_length()
    holes = words.op('xor', active, valid)
    initial = words.op('and', words.op('left', holes, 1), active)
    counters = [initial] + [0] * (width - 1)
    stride = 1
    while stride < words.width:
        shifted = [words.op('left', x, stride) for x in counters]
        carry, added = 0, []
        for x, y in zip(counters, shifted):
            xy = words.op('xor', x, y)
            added.append(words.op('xor', xy, carry))
            carry = words.op('or', words.op('and', x, y), words.op('and', xy, carry))
        counters = added
        stride *= 2
    counters = [words.op('and', x, valid) for x in counters]
    live, moves = valid, []
    for bit in range(width - 1):
        stride = 1 << bit
        moving = words.op('and', live, counters[bit])
        moves.append((moving, stride))
        live = route(words, live, moving, stride)
        for later in range(bit + 1, width - 1):
            counters[later] = route(words, counters[later], moving, stride)
    # live has consecutive low ones. Compute its bit length via bounded shifts.
    count, rest = 0, live
    for bit in reversed(range(width - 1)):
        shifted = words.op('right', rest, 1 << bit)
        if shifted:
            rest = shifted
            count += 1 << bit
    count += bool(rest)
    return tuple(moves), count


def compact_payload(words, value, valid, moves):
    value = words.op('and', value, valid)
    for moving, shift in moves:
        value = route(words, value, moving, shift)
    return value


def first_accepted(engine, candidates, degree):
    """First degree residues below q, or all-zero on insufficient acceptance."""
    if len(candidates) != engine.bits or not 1 <= degree <= engine.n:
        raise ValueError("invalid target dimensions")
    words = engine.words
    valid = engine.less(candidates, engine.constant(engine.q, engine.bits))
    output = [[0] * engine.chunks for _ in range(engine.bits)]
    total = 0
    for chunk, (mask, active) in enumerate(zip(valid, engine.active)):
        moves, count = compact_schedule(words, mask, active)
        take = min(count, max(0, degree - total))
        if take:
            destination, offset = divmod(total, words.width)
            keep = words.mask(take)
            for bit, plane in enumerate(candidates):
                words.loads += 1
                value = compact_payload(words, plane[chunk], mask, moves)
                value = words.op('and', value, keep)
                output[bit][destination] = words.op(
                    'or', output[bit][destination], words.op('left', value, offset))
                if offset + take > words.width:
                    output[bit][destination + 1] = words.op(
                        'or', output[bit][destination + 1],
                        words.op('right', value, words.width - offset))
        total += count
    accepted = total >= degree
    return (tuple(tuple(plane) for plane in output) if accepted
            else (engine.zero,) * engine.bits), accepted


def frame(tag, *fields):
    if any(not isinstance(field, bytes) for field in (tag,) + fields):
        raise TypeError("frame fields must be bytes")
    if any(len(field) >= 1 << 64 for field in (tag,) + fields):
        raise ValueError("finite diagnostic frame overflow")
    return b''.join(len(field).to_bytes(8, 'big') + field for field in (tag,) + fields)


def counter_target(message, parameters, public_key, context=b'', hash_function=sha256):
    """Cold-call accounting includes parameters, full key, statement and blocks."""
    counts = dict(hash_calls=0, hash_input_bytes=0, prehash_calls=0,
                  prehash_input_bytes=0, block_calls=0, block_input_bytes=0)

    def hashed(kind, tag, *fields):
        data = frame(tag, *fields)
        result = hash_function(data).digest()
        if len(result) != 32:
            raise ValueError("finite diagnostic requires 256-bit hash output")
        counts['hash_calls'] += 1
        counts['hash_input_bytes'] += len(data)
        counts[kind + '_calls'] += 1
        counts[kind + '_input_bytes'] += len(data)
        return result

    descriptor = str((parameters.degree, parameters.modulus,
                      parameters.signed_bits, parameters.norm_bound)).encode('ascii')
    parameter_id = hashed('prehash', b'packed-psf-params-v1', descriptor)
    key_id = hashed('prehash', b'packed-psf-key-v1', parameter_id, public_key)
    digest = hashed('prehash', b'packed-psf-statement-v1', parameter_id,
                    key_id, context, message)
    bits = 4 * parameters.degree * (parameters.modulus - 1).bit_length()
    blocks = (bits + 255) // 256
    if blocks > 1 << 64:
        raise ValueError("finite diagnostic counter overflow")
    raw = bytearray(b''.join(hashed('block', b'packed-psf-target-v1', parameter_id,
                                   key_id, digest, j.to_bytes(8, 'big'))
                             for j in range(blocks))[:(bits + 7) // 8])
    if bits % 8:
        raw[-1] &= (1 << (bits % 8)) - 1
    return bytes(raw), counts
