"""Width-one parent masks and literal side proofs over the same original Patricia disclosure."""

from collections import Counter

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from native_mpt_projection import Opened
from native_parent_words import xor
from packed_digit_runs import require
from vindex_external_audit import EMPTY, bit, mpt_join, mpt_leaf, valid_name


def prove(db, epoch, names, *, edge=None, literal=None):
    require((edge is None) != (literal is None) and names and all(map(valid_name, names)), 'invalid native parent request')
    root = db._root_id(epoch)
    if root < 0:
        return b'VISP1\0\0\0', Counter()
    forks = {}
    visible = set()
    for k in names:
        i = root
        last = -1
        while i < db.j:
            if i not in forks:
                site = db.meta.rank('branch_sites', i)-1
                forks[i] = (db.meta.number('bits', site), *db._children(i))
            b, a, z = forks[i]
            require(last < b < 8192, 'malformed archived Patricia discriminator')
            last = b
            i = z if bit(k, b) else a
        visible.add(i)
    program, sides = bytearray(), bytearray()
    stats = Counter(navigation_forks=len(forks))
    todo = [(root, -1)]
    while todo:
        i, parent = todo.pop()
        if i in forks:
            b, a, z = forks[i]
            program.extend(varint(b+2))
            todo.extend(((z,i), (a,i)))
        elif i in visible:
            name, ticket = db._leaf(i)
            program.extend(b'\1'+varint(len(name))+name+ticket[-1])
        else:
            program.append(0)
            _, a, z = forks[parent]
            peer = z if i == a else a
            if i < db.j:
                h = edge(parent, a, z) if edge is not None else literal(i)
                stats['proper_frontiers'] += 1
            else:
                name, ticket = db._leaf(i)
                h = mpt_leaf(name, ticket[-1])
                stats['regenerated_leaf_hashes'] += 1
                if peer < db.j and edge is not None:
                    h = xor(h, edge(parent, a, z))
                    stats['leaf_mask_xors'] += 1
            sides.extend(h)
    coded = edge is not None and bool(sides)
    stats.update(hidden_frontiers=len(sides)//32, program_bytes=len(program), sibling_bytes=len(sides))
    return bytes(b'VISP1'+bytes([4 if coded else 0])+varint(len(program))+program+b'\0'+
                 (b'\1' if coded else b'')+sides), stats


def verify(root, names, packet):
    """A common bottom-up reader for the ordinary literal and genuine width-one wire formats."""
    src = Reader(packet)
    require(src.take(5) == b'VISP1' and names, 'invalid native presentation')
    mode = src.number(1)
    require(mode in (0,4,6,7), 'wrong native parent policy')
    ops = Reader(src.take(natural(src)))
    require(natural(src) == 0 and (mode != 4 or natural(src) == 1), 'wrong native parent width or hints')
    flags = src.take(natural(src)) if mode == 6 else b''
    selectors = Reader(src.take(natural(src))) if mode == 7 else None
    references = {}
    if not len(ops.data):
        src.done()
        require(root == EMPTY and mode == 0 and all(map(valid_name, names)), 'invalid empty historical map')
        return Opened(root, [], [], {}, {}), Counter()
    tests, right, terms, holes, masked = [], [], {}, {}, set()
    todo = [(-1, -1)]
    while todo:
        parent_right, last = todo.pop()
        i = len(tests)
        if parent_right >= 0:
            right[parent_right] = i
        op = natural(ops)
        b = None
        if not op:
            n = len(holes)
            if mode == 6:
                require(n//8 < len(flags), 'missing native frontier decisions')
                if flags[n//8] >> (n%8) & 1:
                    masked.add(i)
            if selectors is not None:
                offset = natural(selectors)
                if offset:
                    references[i] = offset-1
            holes[i] = src.take(32)
        elif op == 1:
            n = natural(ops)
            require(1 <= n <= 1024, 'invalid native key length')
            name = ops.take(n)
            require(valid_name(name), 'invalid native key')
            terms[i] = name, ops.take(32)
        else:
            b = op-2
            require(last < b < 8192, 'invalid native discriminator order')
            todo.extend(((i,b), (-1,b)))
        tests.append(b)
        right.append(0)
    ops.done()
    src.done()
    if selectors is not None:
        selectors.done()
        require(any(offset > 0 for offset in references.values()), 'noncanonical descendant reference')
    require(0 not in holes and (mode == 0 or holes), 'opaque root or empty parent policy')
    if mode == 6:
        n = len(holes)
        require(len(flags) == (n+7)//8 and 0 < len(masked) < n and
                (not n%8 or not flags[-1] >> (n%8)), 'noncanonical native frontier decisions')
    values = [None]*len(tests)
    ends = list(range(1,len(tests)+1)) if references else None
    stats = Counter()
    for i in reversed(range(len(tests))):
        b = tests[i]
        if b is None:
            if i in terms:
                values[i] = mpt_leaf(*terms[i])
                stats['native_leaves'] += 1
            continue
        a, z = i+1, right[i]
        if ends is not None:
            ends[i] = ends[z]
        if a in holes or z in holes:
            h, peer = (a,z) if a in holes else (z,a)
            require(peer not in holes and values[peer] is not None, 'fork lacks an opened child')
            word = holes[h]
            if (mode == 4 or h in masked) and tests[peer] is not None:
                word = xor(word, values[peer])
                stats['xor_operands'] += 1
            if h in references:
                ref = peer+references[h]
                require(ref < ends[peer] and tests[ref] is not None and values[ref] is not None,
                        'unavailable descendant reference in an occupied native subtree')
                word = xor(word,values[ref])
                stats['xor_operands'] += 1
                stats['descendant_references'] += ref != peer
            values[h] = word
        values[i] = mpt_join(b, values[a], values[z])
        stats['native_forks'] += 1
    require(values[0] == root, 'different authenticated historical map')
    result = Opened(root, tests, right, terms, values)
    for name in names:
        result.lookup(name)
    return result, stats
