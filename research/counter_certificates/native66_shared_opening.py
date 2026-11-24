"""Construct an ordinary VIndex multiproof from the original 66-byte version records."""

from collections import Counter
from struct import Struct

from ct_semantic_index import varint
from packed_digit_runs import require
from vindex_external_audit import NODE, U64, VALUE, bit, valid_name


FIELDS = Struct('>HQQ')


def prove(db, epoch, names):
    """Read search-path fields, one digest per hidden frontier, and visible native terminal data."""
    require(0 <= epoch <= db.epochs and names and all(map(valid_name, names)), 'invalid old native request')
    root = U64.unpack(db.files['roots'].take((db.epochs-epoch)*U64.size, U64.size))[0]
    if not root:
        return b'VISP1\0\0\0', Counter()
    nodes = db.files['nodes']
    opened = {}
    for name in names:
        v = root
        last = -1
        while True:
            if v not in opened:
                opened[v] = FIELDS.unpack(nodes.take((v-1)*NODE.size+2*U64.size, FIELDS.size))
            code, left, right = opened[v]
            if not code:
                break
            b = code-1
            require(last < b < 8192, 'incorrect stock discriminator order')
            last = b
            v = right if bit(name, b) else left
    program = bytearray()
    hidden = bytearray()
    stack = [root]
    stored = Counter()
    while stack:
        v = stack.pop()
        if v not in opened:
            program.append(0)
            hidden.extend(nodes.take(v*NODE.size-32, 32))
            continue
        code, left, right = opened[v]
        if code:
            program.extend(varint(code+1))
            stack.extend((right, left))
            stored['navigation_forks'] += 1
        else:
            size = int.from_bytes(db.files['keys'].take(left, 2), 'big')
            key = db.files['keys'].take(left+2, size)
            require(valid_name(key), 'invalid original opening key')
            value = db.files['values'].take(right+VALUE.size-32, 32)
            program.extend(b'\1'+varint(size)+key+value)
    stored.update(program_bytes=len(program), sibling_bytes=len(hidden), hidden_frontiers=len(hidden)//32)
    packet = b'VISP1\0'+varint(len(program))+program+b'\0'+hidden
    return bytes(packet), stored
