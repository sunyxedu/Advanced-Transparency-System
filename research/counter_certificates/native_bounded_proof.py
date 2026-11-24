"""Return original historical VIndex paths using a planned mixture of literals and parent checks."""

from collections import Counter

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from native_parent_projection import verify
from native_parent_words import xor
from packed_digit_runs import require
from vindex_external_audit import bit, mpt_join, mpt_leaf, valid_name


def prove(db, epoch, names, cache=None, *, side=None, prepare=None):
    require(names and all(map(valid_name,names)) and (cache is not None or side is not None), 'invalid original names or archive')
    root = db._root_id(epoch)
    if root < 0:
        return b'VISP1\0\0\0', Counter()
    nav, leaves, rules, literal_positions = {}, {}, {}, {}
    work = Counter()
    def rule(v):
        if v not in rules:
            if cache.mixed:
                rules[v] = cache.policy(v)
            else:
                literal_positions[v] = cache.literal_position(v)
                rules[v] = int(literal_positions[v] is not None)
        return rules[v]
    def fork(v):
        if v not in nav:
            site = db.meta.rank('branch_sites',v)-1
            nav[v] = (db.meta.number('bits',site), *db._children(v))
        return nav[v]
    def terminal(v):
        if v not in leaves:
            k,ticket = db._leaf(v)
            leaves[v] = (k,ticket[-1])
        return leaves[v]
    def primitive(v):
        work['fresh_leaves'] += 1
        return mpt_leaf(*terminal(v))
    def equation(a,b):
        work['equations'] += 1
        return cache.edge(a,b)
    def rebuild(target):
        result = []
        stack = [(target,0)]
        while stack:
            v, phase = stack.pop()
            if phase:
                test,a,b = fork(v)
                if phase == 1:
                    right = result.pop()
                    left = result.pop()
                else:
                    known = result.pop()
                    other = xor(known,equation(a,b))
                    work['rebuild_xors'] += 1
                    left,right = (known,other) if phase == 2 else (other,known)
                result.append(mpt_join(test,left,right))
                work['fresh_joins'] += 1
            elif v >= db.j:
                result.append(primitive(v))
            elif rule(v)&1:
                if cache.mixed:
                    result.append(cache.word(v))
                else:
                    result.append(cache.table.digest('words',literal_positions[v]))
                work['literal_hits'] += 1
            else:
                test,a,b = fork(v)
                if not rule(v)&2 or min(a,b) >= db.j:
                    stack.extend(((v,1),(b,0),(a,0)))
                elif a >= db.j or b >= db.j:
                    proper = equation(a,b)
                    left,right = (primitive(a),proper) if a >= db.j else (proper,primitive(b))
                    result.append(mpt_join(test,left,right))
                    work['fresh_joins'] += 1
                else:
                    side = bool(rule(v)&4)
                    stack.extend(((v,3 if side else 2),(b if side else a,0)))
        require(len(result) == 1, 'incomplete regenerated native digest')
        return result[0]
    visible = set()
    for k in names:
        v = root
        last = -1
        while v < db.j:
            visible.add(v)
            b,a,z = fork(v)
            require(last < b < 8192, 'invalid old native path')
            last = b
            v = z if bit(k,b) else a
        visible.add(v)
    if prepare is not None:
        prepare(root,visible,nav)
    program, words = bytearray(), bytearray()
    marked = []
    todo = [(root,-1)]
    while todo:
        v,p = todo.pop()
        if v not in visible:
            program.append(0)
            _,a,b = fork(p)
            if side is not None:
                word,mask = side(v,b if v == a else a,primitive)
                require(isinstance(word,bytes) and len(word) == 32 and type(mask) is bool, 'invalid native side response')
                words.extend(word)
                marked.append(mask)
            elif v < db.j and rule(p)&2 and not rule(v)&1:
                words.extend(equation(a,b))
                marked.append((b if a == v else a) < db.j)
            else:
                words.extend(rebuild(v))
                marked.append(False)
        elif v < db.j:
            test,a,b = fork(v)
            program.extend(varint(test+2))
            todo.extend(((b,v),(a,v)))
        else:
            k,h = terminal(v)
            program.extend(b'\1'+varint(len(k))+k+h)
    coded = sum(marked)
    if coded == 0:
        mode, selectors = 0,b''
    elif coded == len(marked):
        mode, selectors = 4,b'\1'
    else:
        flags = bytearray((len(marked)+7)//8)
        for i,t in enumerate(marked):
            flags[i//8] |= int(t) << (i%8)
        mode, selectors = 6, varint(len(flags))+flags
    work.update(frontiers=len(marked), coded=coded, selector_bytes=len(selectors), navigation_forks=len(nav))
    return bytes(b'VISP1'+bytes([mode])+varint(len(program))+program+b'\0'+selectors+words),work


def ordinary(root, names, packet):
    view,work = verify(root,names,packet)
    reader = Reader(packet)
    reader.take(6)
    program = reader.take(natural(reader))
    words = b''.join(view.values[i] for i,b in enumerate(view.bits) if b is None and i not in view.term)
    return b'VISP1\0'+varint(len(program))+program+b'\0'+words, view, work
