"""Detached temporal-table verifier for the research relation diagnostic.

Checkpoints must already be authenticated under a policy requiring semantic
replay. This module checks no signatures. Its multiple-key raw record format
and bounded JSON transport are diagnostic formats, not the CT wire protocol.
Only standard-library modules are imported; no producer or audit state is read.
"""
import hashlib
import json


MAX_COUNT = (1 << 64)-1
MAX_RECORD = 1 << 16
MAX_WIRE = 16 << 20


def encode(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def digest(tag, profile, *values):
    return hashlib.sha256(encode(['ats-temporal-manifest-diagnostic-v1', tag, profile, *values])).hexdigest()


def require(condition):
    if not condition:
        raise ValueError('invalid temporal diagnostic input')


def shape(value, size):
    require(type(value) is list and len(value) == size)


def natural(value, bound=MAX_COUNT):
    return type(value) is int and 0 <= value <= bound


def is_hash(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def parameters(profile):
    shape(profile, 3)
    width, a, context = profile
    require(natural(width, 256) and width >= 2 and natural(a) and
            1 <= a <= width.bit_length()-1 and is_hash(context))
    return width, a, 1 << a


def decode(data):
    require(type(data) is bytes and len(data) <= MAX_WIRE)
    value = json.loads(data)
    require(encode(value) == data)
    return value


def raw_leaf(data):
    return hashlib.sha256(b'\x00'+data).hexdigest()


def raw_parent(left, right):
    return hashlib.sha256(b'\x01'+bytes.fromhex(left)+bytes.fromhex(right)).hexdigest()


def raw_empty():
    return hashlib.sha256(b'').hexdigest()


def project(profile, raw):
    width, _, _ = parameters(profile)
    size = (width+7)//8
    require(type(raw) is bytes and 6 <= len(raw) <= MAX_RECORD)
    number = int.from_bytes(raw[:2], 'big')
    offset = 2+number*size
    require(offset+4 <= len(raw) and int.from_bytes(raw[offset:offset+4], 'big') == len(raw)-offset-4)
    keys = [int.from_bytes(raw[2+i*size:2+(i+1)*size], 'big') for i in range(number)]
    require(all(key < 1 << width for key in keys) and all(x < y for x, y in zip(keys, keys[1:])))
    return keys, raw_leaf(raw)


def record_from_hex(value):
    require(type(value) is str and len(value) <= 2*MAX_RECORD and len(value) % 2 == 0)
    raw = bytes.fromhex(value)
    require(raw.hex() == value)
    return raw


def chain_empty(profile, key):
    return digest('chain-empty', profile, key)


def chain_next(profile, key, previous, position, raw_position, value, count):
    return digest('chain-next', profile, key, previous, position, raw_position, value, count)


def checkpoint(profile, raw_count, event_count, raw_root, source_root):
    return [raw_count, event_count, raw_root, source_root,
            digest('checkpoint', profile, raw_count, event_count, raw_root, source_root)]


def checked_checkpoint(profile, cp):
    parameters(profile)
    shape(cp, 5)
    raw_count, event_count, raw_root, source_root, seal = cp
    require(natural(raw_count) and natural(event_count) and all(is_hash(x) for x in cp[2:]))
    require(cp == checkpoint(profile, raw_count, event_count, raw_root, source_root))
    if raw_count == 0:
        require(event_count == 0 and raw_root == raw_empty())
    if event_count == 0:
        require(source_root == digest('source-empty', profile))
    return raw_count, event_count


def checked_event(profile, cp, event):
    shape(event, 6)
    position, key, value, occurrences, chain, raw_position = event
    width, _, _ = parameters(profile)
    require(natural(position) and position < cp[1] and natural(key, (1 << width)-1))
    require(is_hash(value) and natural(occurrences) and 1 <= occurrences <= position+1 and is_hash(chain))
    require(natural(raw_position) and raw_position < cp[0])
    return event


def inclusion_root(count, position, leaf, path, parent):
    require(natural(position) and position < count and type(path) is list)
    directions, size = [], count
    while size > 1:
        split = 1 << ((size-1).bit_length()-1)
        right = position >= split
        directions.append(right)
        if right:
            position -= split
            size -= split
        else:
            size = split
    require(len(path) == len(directions))
    for right, sibling in zip(reversed(directions), path):
        require(is_hash(sibling))
        leaf = parent(sibling, leaf) if right else parent(leaf, sibling)
    return leaf


def checked_source(profile, cp, opening):
    shape(opening, 3)
    event, manifest, path = opening
    checked_event(profile, cp, event)
    require(is_hash(manifest))
    leaf = digest('source-leaf', profile, event, manifest)
    require(inclusion_root(cp[1], event[0], leaf, path,
                           lambda l, r: digest('source-node', profile, l, r)) == cp[3])
    return event


def valuation(radix, end):
    require(natural(end) and end > 0)
    value = 0
    while end % radix == 0:
        end //= radix
        value += 1
    return value


def interval(profile, ref):
    _, a, radix = parameters(profile)
    shape(ref, 4)
    level, start, kind, index = ref
    require(natural(level, (64+a-1)//a+1) and natural(start))
    if level == 0:
        require(kind == 'leaf' and type(index) is int and index == 0 and start < MAX_COUNT)
        return start, start+1
    child = 1 << (a*(level-1))
    require(start % (radix*child) == 0 and natural(index))
    if kind == 'P':
        require(1 <= index <= radix)
        begin, end = start, start+index*child
    else:
        require(kind == 'Q' and 1 <= index < radix)
        begin, end = start+index*child, start+radix*child
    require(begin < end <= MAX_COUNT)
    return begin, end


def cover(profile, lower, upper):
    """Independent XOR-LCA implementation, compared with the cost oracle."""
    _, a, radix = parameters(profile)
    require(natural(lower) and natural(upper) and lower <= upper)
    if lower == upper:
        return []

    def whole(h, b):
        return [h, b, 'P', radix] if h else [0, b, 'leaf', 0]

    def prefix(h, b, end):
        size = 1 << (a*h)
        if end == b+size:
            return [whole(h, b)]
        child = size//radix
        q, tail = divmod(end-b, child)
        result = [[h, b, 'P', q]] if q else []
        return result+prefix(h-1, b+q*child, end) if tail else result

    def suffix(h, b, begin):
        if begin == b:
            return [whole(h, b)]
        child = 1 << (a*(h-1))
        i, tail = divmod(begin-b, child)
        if tail == 0:
            return [[h, b, 'Q', i]]
        result = suffix(h-1, b+i*child, begin)
        return result+([[h, b, 'Q', i+1]] if i+1 < radix else [])

    if lower == 0:
        height = ((upper-1).bit_length()+a-1)//a
        return prefix(height, 0, upper)
    height = ((lower ^ (upper-1)).bit_length()+a-1)//a
    if height == 0:
        return [whole(0, lower)]
    size = 1 << (a*height)
    start = lower//size*size
    if lower == start and upper == start+size:
        return [whole(height, start)]
    child = size//radix
    left, right = (lower-start)//child, (upper-1-start)//child
    return (suffix(height-1, start+left*child, lower)
            +[whole(height-1, start+i*child) for i in range(left+1, right)]
            +prefix(height-1, start+right*child, upper))


def geometry(distinct):
    part = 1 << (2*distinct-1).bit_length()
    vertices = 2*part
    return part, vertices, max(1, (2*vertices+255)//256)


def endpoints(profile, seed, key, part):
    value = bytes.fromhex(digest('set-endpoints', profile, seed, key))
    return [int.from_bytes(value[:16], 'big') & (part-1),
            part+(int.from_bytes(value[16:], 'big') & (part-1))]


def checked_slot(profile, table, key, opening):
    distinct, seed, root = table
    part, vertices, blocks = geometry(distinct)
    shape(opening, 2)
    ends = endpoints(profile, seed, key, part)
    cells = []
    for vertex, proof in zip(ends, opening):
        shape(proof, 3)
        index, payload, path = proof
        require(natural(index) and index == vertex//128 and is_hash(payload))
        require(type(path) is list and len(path) == blocks.bit_length()-1)
        bits = int.from_bytes(bytes.fromhex(payload), 'little')
        require(vertices >= 128 or bits >> (2*vertices) == 0)
        value = digest('set-block', profile, vertices, index, payload)
        at = index
        for sibling in path:
            require(is_hash(sibling))
            value = digest('set-node', profile, sibling, value) if at & 1 else digest('set-node', profile, value, sibling)
            at //= 2
        require(at == 0 and value == root)
        cells.append((bits >> (2*(vertex % 128))) & 3)
    side = (cells[0] ^ cells[1]) & 1
    return ends[side], bool(cells[side] & 2)


def checked_manifest(profile, cp, ref, proof):
    shape(proof, 3)
    source, descriptor, path = proof
    birth = checked_source(profile, cp, source)
    begin, end = interval(profile, ref)
    require(ref[0] > 0 and birth[0] == end-1)
    shape(descriptor, 3)
    require(descriptor[0] == ref and descriptor[1] == [begin, end])
    # Validate numeric types even when Python equality would equate bool/int.
    interval(profile, descriptor[0])
    shape(descriptor[1], 2)
    require(all(natural(x) for x in descriptor[1]))
    shape(descriptor[2], 3)
    distinct, seed, table_root = descriptor[2]
    require(natural(distinct) and 1 <= distinct <= end-begin and is_hash(seed) and is_hash(table_root))
    _, _, radix = parameters(profile)
    size = radix*valuation(radix, end)+1
    offset = (ref[0]-1)*radix+(ref[3] if ref[2] == 'Q' else 0)
    require(offset < size and type(path) is list and len(path) == (size-1).bit_length())
    value = digest('manifest-entry', profile, end, size, offset, descriptor)
    at = offset
    for sibling in path:
        require(is_hash(sibling))
        value = digest('manifest-node', profile, sibling, value) if at & 1 else digest('manifest-node', profile, value, sibling)
        at //= 2
    require(at == 0 and digest('manifest-root', profile, end, size, value) == source[1])
    return descriptor[2]


def checked_exclusion(profile, cp, key, ref, proof):
    begin, end = interval(profile, ref)
    require(end <= cp[1])
    if ref[0] == 0:
        shape(proof, 2)
        require(proof[0] == 'leaf')
        event = checked_source(profile, cp, proof[1])
        require(event[0] == begin and event[1] != key)
        return
    shape(proof, 3)
    require(proof[0] == 'table')
    table = checked_manifest(profile, cp, ref, proof[1])
    negative = proof[2]
    require(type(negative) is list and len(negative) in (2, 4))
    require(type(negative[0]) is int and negative[0] in (0, 1))
    shape(negative, 2 if negative[0] == 0 else 4)
    selected, occupied = checked_slot(profile, table, key, negative[1])
    if negative[0] == 0:
        require(not occupied)
        return
    owner = checked_source(profile, cp, negative[2])
    require(occupied and begin <= owner[0] < end and owner[1] != key)
    require(checked_slot(profile, table, owner[1], negative[3]) == (selected, True))


def verify_latest(profile, cp, key, data):
    try:
        _, count = checked_checkpoint(profile, cp)
        width, _, _ = parameters(profile)
        require(natural(key, (1 << width)-1))
        value = decode(data)
        shape(value, 4)
        version, positive, exclusions, record = value
        require(type(version) is int and version == 1 and type(exclusions) is list)
        if positive is None:
            require(record is None)
            answer, start = None, 0
        else:
            answer = checked_source(profile, cp, positive)
            keys, record_hash = project(profile, record_from_hex(record))
            require(answer[1] == key and key in keys and record_hash == answer[2])
            start = answer[0]+1
        references = cover(profile, start, count)
        require(len(exclusions) == len(references))
        for ref, proof in zip(references, exclusions):
            checked_exclusion(profile, cp, key, ref, proof)
        return True, answer
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False, None


def verify_history(profile, cp, key, data, records):
    accepted, head = verify_latest(profile, cp, key, data)
    if not accepted or type(records) is not list:
        return False
    if head is None:
        return not records
    try:
        require(len(records) == head[3])
        previous, previous_raw, chain = -1, -1, chain_empty(profile, key)
        for count, record in enumerate(records, 1):
            shape(record, 3)
            position, raw_position, raw_hex = record
            require(natural(position) and previous < position < cp[1] and
                    natural(raw_position) and previous_raw < raw_position < cp[0])
            keys, value = project(profile, record_from_hex(raw_hex))
            require(key in keys)
            chain = chain_next(profile, key, chain, position, raw_position, value, count)
            previous, previous_raw = position, raw_position
        return previous == head[0] and previous_raw == head[5] and value == head[2] and chain == head[4]
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False


def verify_raw_source(profile, cp, position, raw, proof):
    try:
        count, _ = checked_checkpoint(profile, cp)
        require(type(raw) is bytes and len(raw) <= MAX_RECORD)
        return inclusion_root(count, position, raw_leaf(raw), proof, raw_parent) == cp[2]
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False


def consistent(old_count, new_count, old_root, new_root, proof, parent, empty):
    """Recursive reconstruction of both prefix-tree shapes, without state."""
    require(type(proof) is list and all(is_hash(x) for x in proof))
    require(0 <= old_count <= new_count)
    if old_count == 0:
        return old_root == empty and proof == []
    if old_count == new_count:
        return old_root == new_root and proof == []
    at = 0

    def take():
        nonlocal at
        require(at < len(proof))
        value = proof[at]
        at += 1
        return value

    def reconstruct(first, second, supplied):
        if first == second:
            value = old_root if supplied else take()
            return value, value
        split = 1 << ((second-1).bit_length()-1)
        if first <= split:
            old, left = reconstruct(first, split, supplied)
            return old, parent(left, take())
        old_right, new_right = reconstruct(first-split, second-split, False)
        left = take()
        return parent(left, old_right), parent(left, new_right)

    old, new = reconstruct(old_count, new_count, True)
    return at == len(proof) and old == old_root and new == new_root


def verify_extension(profile, old, new, data):
    try:
        old_raw, old_events = checked_checkpoint(profile, old)
        new_raw, new_events = checked_checkpoint(profile, new)
        proof = decode(data)
        shape(proof, 3)
        require(type(proof[0]) is int and proof[0] == 1)
        return (consistent(old_raw, new_raw, old[2], new[2], proof[1], raw_parent, raw_empty()) and
                consistent(old_events, new_events, old[3], new[3], proof[2],
                           lambda l, r: digest('source-node', profile, l, r), digest('source-empty', profile)))
    except (ValueError, TypeError, IndexError, OverflowError, RecursionError):
        return False
