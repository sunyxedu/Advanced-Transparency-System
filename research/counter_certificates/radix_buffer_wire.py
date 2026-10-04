"""Detached verifier for the radix-buffer relation diagnostic.

This is a bounded Python test format, not a native backend or a deployed wire
protocol. The checkpoint is an ALREADY AUTHENTICATED, semantically replayed
input. No certificate, raw projection, retry-security or quantum claim follows
from accepting it. This module imports no producer, table builder or oracle.
"""
import hashlib
import json


MAX_COUNT = (1 << 64)-1
MAX_WIRE_BYTES = 8 << 20  # Diagnostic resource limit, not an asymptotic claim.


def encode(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def digest(tag, profile, *values):
    return hashlib.sha256(encode(['ats-radix-buffer-diagnostic-v1', tag, profile, *values])).hexdigest()


def is_hash(value):
    return (type(value) is str and len(value) == 64 and
            all(c in '0123456789abcdef' for c in value))


def natural(value, maximum=MAX_COUNT):
    return type(value) is int and 0 <= value <= maximum


def require(condition):
    if not condition:
        raise ValueError('invalid diagnostic proof')


def shape(value, length):
    require(type(value) is list and len(value) == length)


def parameters(profile):
    shape(profile, 4)
    width, digit_bits, capacity, context = profile
    require(natural(width, 256) and width >= 2 and
            natural(digit_bits) and 1 <= digit_bits <= width.bit_length()-1)
    require(natural(capacity, width) and
            max(1 << digit_bits, (width+width.bit_length()-1)//width.bit_length()) <= capacity)
    require(is_hash(context))
    height = (width+digit_bits-1)//digit_bits
    return width, digit_bits, capacity, height, height*digit_bits-width


def matches(profile, key, depth, prefix):
    width, a, _, height, padding = parameters(profile)
    return (key << padding) >> ((height-depth)*a) == prefix


def next_digit(profile, key, depth):
    _, a, _, height, padding = parameters(profile)
    return ((key << padding) >> ((height-depth-1)*a)) & ((1 << a)-1)


def checked_event(profile, count, event):
    shape(event, 5)
    position, key, value, occurrences, chain = event
    width, *_ = parameters(profile)
    require(natural(position) and position < count and natural(key, (1 << width)-1))
    require(is_hash(value) and natural(occurrences) and 1 <= occurrences <= position+1 and is_hash(chain))
    return event


def chain_empty(profile, key):
    return digest('key-chain-empty', profile, key)


def chain_next(profile, key, previous, position, value, occurrences):
    return digest('key-chain-next', profile, key, previous, position, value, occurrences)


def empty_trie(profile):
    return digest('trie-empty', profile)


def checkpoint_hash(profile, count, source, trie):
    return digest('checkpoint', profile, count, source, trie)


def source_directions(count, position):
    """Top-down left/right choices in the unpadded RFC-style split shape."""
    directions = []
    while count > 1:
        left = 1 << ((count-1).bit_length()-1)
        right = position >= left
        directions.append(right)
        if right:
            count -= left
            position -= left
        else:
            count = left
    return directions


def checked_source(profile, count, source, opening):
    shape(opening, 2)
    event, siblings = opening
    checked_event(profile, count, event)
    directions = source_directions(count, event[0])
    require(type(siblings) is list and len(siblings) == len(directions))
    root = digest('source-leaf', profile, event)
    for right, sibling in zip(reversed(directions), siblings):
        require(is_hash(sibling))
        root = digest('source-node', profile, sibling, root) if right else digest('source-node', profile, root, sibling)
    require(root == source)
    return event


def geometry(distinct):
    part = 1 << (2*distinct-1).bit_length()
    vertices = 2*part
    return part, vertices, max(1, (2*vertices+255)//256)


def endpoints(profile, seed, key, part):
    data = bytes.fromhex(digest('set-endpoints', profile, seed, key))
    return [int.from_bytes(data[:8], 'big') & (part-1),
            part+(int.from_bytes(data[8:16], 'big') & (part-1))]


def checked_set(profile, length, descriptor):
    shape(descriptor, 3)
    distinct, seed, root = descriptor
    require(natural(distinct) and 1 <= distinct <= length and is_hash(seed) and is_hash(root))
    return descriptor


def checked_slot(profile, descriptor, key, opening):
    distinct, seed, root = descriptor
    _, vertices, blocks = geometry(distinct)
    ends = endpoints(profile, seed, key, vertices//2)
    shape(opening, 2)
    cells = []
    for vertex, block_proof in zip(ends, opening):
        shape(block_proof, 3)
        index, payload, siblings = block_proof
        require(natural(index) and index == vertex//128 and is_hash(payload))
        require(type(siblings) is list and len(siblings) == blocks.bit_length()-1)
        bits = int.from_bytes(bytes.fromhex(payload), 'little')
        if vertices < 128:
            require(bits >> (2*vertices) == 0)
        value = digest('set-block', profile, vertices, index, payload)
        at = index
        for sibling in siblings:
            require(is_hash(sibling))
            value = digest('set-node', profile, sibling, value) if at & 1 else digest('set-node', profile, value, sibling)
            at //= 2
        require(at == 0 and value == root)
        cells.append((bits >> (2*(vertex % 128))) & 3)
    side = (cells[0] ^ cells[1]) & 1
    return ends[side], bool(cells[side] & 2)


def checked_header(profile, count, header, depth, prefix):
    _, _, capacity, height, _ = parameters(profile)
    require(type(header) is list and len(header) in (6, 11))
    require(type(header[1]) is int and header[1] == depth and
            type(header[2]) is int and header[2] == prefix)
    if depth == height:
        shape(header, 6)
        tag, _, _, received, upper, head = header
        require(tag == 'leaf' and natural(received) and 1 <= received <= count and natural(upper))
        checked_event(profile, count, head)
        require(head[0] == upper and matches(profile, head[1], depth, prefix))
        return
    shape(header, 11)
    tag, _, _, received, begin, lower, upper, length, table, content, directory = header
    require(tag == 'node' and natural(received) and 1 <= received <= count and natural(begin, received))
    require(natural(length, capacity-1) and length == received-begin and begin % capacity == 0)
    require(type(lower) is int and -1 <= lower < count and natural(upper) and upper < count)
    require((lower == -1) == (begin == 0) and ((lower == upper) if length == 0 else (lower < upper)))
    require(is_hash(content) and is_hash(directory))
    if length:
        checked_set(profile, length, table)
    else:
        require(table is None and content == digest('buffer', profile, []))
    if depth == 0:
        require(received == count and upper == count-1)


def checked_exclusion(profile, count, source, header, key, proof):
    """Header is already authenticated and shape-checked by the caller."""
    require(type(proof) is list and len(proof) >= 1)
    length, table = header[7:9]
    if length == 0:
        require(proof == ['empty'])
        return
    require(proof[0] in ('free', 'collision'))
    shape(proof, 2 if proof[0] == 'free' else 4)
    selected, occupied = checked_slot(profile, table, key, proof[1])
    if proof[0] == 'free':
        require(not occupied)
        return
    require(occupied)
    owner = checked_source(profile, count, source, proof[2])
    require(owner[1] != key and header[5] < owner[0] <= header[6] and
            matches(profile, owner[1], header[1], header[2]))
    require(checked_slot(profile, table, owner[1], proof[3]) == (selected, True))


def checked_child(profile, directory, digit, child, siblings):
    _, a, *_ = parameters(profile)
    require(is_hash(child) and type(siblings) is list and len(siblings) == a)
    value = digest('child-slot', profile, digit, child)
    at = digit
    for sibling in siblings:
        require(is_hash(sibling))
        value = digest('child-node', profile, sibling, value) if at & 1 else digest('child-node', profile, value, sibling)
        at //= 2
    require(at == 0 and value == directory)


def verify_latest(profile, checkpoint, key, wire):
    """Return (accepted, answer); an accepted absent answer is (True, None)."""
    try:
        width, a, _, height, _ = parameters(profile)
        shape(checkpoint, 2)
        count, committed = checkpoint
        require(natural(count) and is_hash(committed) and natural(key, (1 << width)-1))
        require(type(wire) is bytes and len(wire) <= MAX_WIRE_BYTES)
        envelope = json.loads(wire)
        # Exact canonical encoding rules out ignored keys/fields and alternate
        # integer spellings, duplicate JSON members and trailing bytes.
        require(encode(envelope) == wire)
        shape(envelope, 6)
        version, declared, source, trie, steps, claim = envelope
        require(type(version) is int and version == 1 and type(declared) is int and declared == count)
        require(is_hash(source) and is_hash(trie) and checkpoint_hash(profile, count, source, trie) == committed)
        require(type(steps) is list and 1 <= len(steps) <= height+1)
        if claim is not None:
            checked_event(profile, count, claim)
        if count == 0:
            require(source == digest('source-empty', profile) and trie == empty_trie(profile))
        expected, depth, prefix = trie, 0, 0
        for index, step in enumerate(steps):
            final = index+1 == len(steps)
            if expected == empty_trie(profile):
                require(step == ['absent'] and final and claim is None)
                return True, None
            require(type(step) is list and len(step) >= 2)
            header, mode = step[:2]
            checked_header(profile, count, header, depth, prefix)
            require(digest('trie-node', profile, header) == expected)
            if depth == height:
                shape(step, 2)
                require(mode == 'leaf' and final and header[5][1] == key and claim == header[5])
                return True, header[5]
            if mode == 'buffer':
                shape(step, 3)
                records = step[2]
                require(final and type(records) is list and len(records) == header[7] and len(records) > 0)
                require(digest('buffer', profile, records) == header[9])
                last, answer = header[5], None
                for event in records:
                    checked_event(profile, count, event)
                    require(last < event[0] <= header[6] and matches(profile, event[1], depth, prefix))
                    last = event[0]
                    if event[1] == key:
                        answer = event
                require(last == header[6] and answer is not None and claim == answer)
                return True, answer
            shape(step, 5)
            require(mode == 'descend' and not final)
            checked_exclusion(profile, count, source, header, key, step[2])
            digit = next_digit(profile, key, depth)
            checked_child(profile, header[10], digit, step[3], step[4])
            expected, depth, prefix = step[3], depth+1, (prefix << a)+digit
        return False, None
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False, None


def verify_history(profile, checkpoint, key, wire, records):
    """Digest occurrences; projection and actual record-byte checking are external."""
    accepted, answer = verify_latest(profile, checkpoint, key, wire)
    if not accepted or type(records) is not list:
        return False
    if answer is None:
        return not records
    try:
        require(len(records) == answer[3])
        previous, chain = -1, chain_empty(profile, key)
        for count, record in enumerate(records, 1):
            shape(record, 2)
            position, value = record
            require(natural(position) and previous < position < checkpoint[0] and is_hash(value))
            chain = chain_next(profile, key, chain, position, value, count)
            previous = position
        return records[-1] == [answer[0], answer[2]] and chain == answer[4]
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False
