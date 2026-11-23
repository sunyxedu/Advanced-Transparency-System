"""Recover a historical node's native layout from the selected digest and its ordinary radix geometry."""

from functools import lru_cache
from io import BytesIO

from balance_radix import Head
from ct_balance_log import route
from ct_semantic_index import varint
from four_slot_archive import Store, read_geometry
from four_slot_layout import Test, ordinary_or_slots
from native_reorder_tape import natural, take
from packed_digit_runs import require
import single_posting_merkle as native

MAGIC = b'QFlogic1'
PATH = b'QFpoint2'
FULL = 16
MASKS = (1, 2, 4, 8)


@lru_cache(maxsize=1024)
def hot_rules(bit, slot):
    mask = 1 << slot
    others = tuple(m for m in MASKS if m != mask)
    complement = Test(1, bit, masks=others)
    outer_masks = tuple(sorted((mask, 15 ^ mask), key=lambda m: m & -m))
    outer = Test(2, bit, bit+1, bit+1, outer_masks)
    return complement, outer


def outer_hash(layout, outer, slot, hot, rest):
    if outer.masks[0] == 1 << slot:
        return outer.digest(layout, (hot, rest))
    return outer.digest(layout, (rest, hot))


def native_choice(layout, spec, children, expected):
    if spec.digest(layout, children) == expected:
        return -1, None
    require(spec.kind == 1 and spec.masks == MASKS, 'invalid archived logical fork')
    for slot, digest in enumerate(children):
        complement, outer = hot_rules(spec.bit, slot)
        rest = complement.digest(layout, children[:slot] + children[slot+1:])
        if outer_hash(layout, outer, slot, digest, rest) == expected:
            return slot, rest
    raise ValueError('no native layout matches the archived digest')


def pack_projection(publisher):
    """Record only the logical forks used at the published roots and the actual digests already computed."""
    base = publisher.base
    logical = Store(publisher.store.layout)
    mapping = {0: 0}
    for epoch, root in enumerate(base.roots[1:], 1):
        stack = [(root, None)]
        while stack:
            i, pending = stack.pop()
            if i in mapping:
                continue
            point = base.nodes[i]
            actual = publisher.store.hashes[publisher.cache[i]]
            if point.head is not None:
                mapping[i] = logical.leaf(point.key, point.head, known_digest=actual)
            elif pending is None:
                rule, children = publisher.parts(i)
                stack.append((i, (rule, children)))
                stack.extend((v, None) for _,v in children if v not in mapping)
            else:
                rule, children = pending
                spec, ids = ordinary_or_slots(rule, [(m,mapping[v]) for m,v in children])
                mapping[i] = logical.fork(spec, ids, known_digest=actual)
                require(logical.hashes[mapping[i]] == actual, 'inconsistent digest on shared geometry')
        logical.roots.append(mapping[root])
        require(logical.root(epoch) == publisher.store.root(epoch), 'changed historical root')
    blob, metadata = logical.packed()
    return MAGIC+blob[8:], metadata


class Directory:
    def __init__(self, data, *, remember=False):
        archive = read_geometry(data, MAGIC)
        self.layout = archive.layout
        self.hashes, self.nodes, self.roots = archive.hashes, archive.nodes, archive.roots
        self.choices = {} if remember else None
        for i in range(1, len(self.nodes)):
            spec, ids = self.nodes[i]
            if spec is None:
                continue
            require(spec.kind in (0, 1), 'unexpected selector in fixed geometry')
            choice = self.recover(i)
            if remember and choice[0] >= 0:
                self.choices[i] = choice

    def recover(self, i):
        spec, ids = self.nodes[i]
        children = tuple(self.hashes[v] for v in ids)
        return native_choice(self.layout, spec, children, self.hashes[i])

    def root(self, epoch):
        return self.hashes[self.roots[epoch]]

    def proof(self, epoch, name):
        v = self.roots[epoch]
        if not v:
            return PATH+b'\0'
        key = route(name)
        address = self.layout.address(name, key)
        path = []
        while self.nodes[v][0] is not None:
            spec, ids = self.nodes[v]
            slot = spec.choose(self.layout, address)
            if slot < 0:
                tip = b'\3'+spec.wire()+b''.join(self.hashes[x] for x in ids)
                break
            others = [self.hashes[x] for j,x in enumerate(ids) if j != slot]
            code = spec.wire()
            if spec.kind == 1 and spec.masks == MASKS:
                selected, rest = self.recover(v) if self.choices is None else self.choices.get(v, (-1,None))
                code = bytes([FULL+1+selected])+varint(spec.bit)
                if selected == slot:
                    others = [rest]
            path.append(code+b''.join(others))
            v = ids[slot]
        else:
            actual, head = self.nodes[v][1]
            tip = b'\1' if actual == key else b'\2'+actual.to_bytes(32,'big')
            tip += varint(head.last)+varint(head.count)+head.posting
        return PATH+tip+varint(len(path))+b''.join(reversed(path))


def verify(layout, root, name, wire, *, statistics=None):
    reader = BytesIO(wire)
    require(take(reader,8) == PATH, 'wrong logical point format')
    typ = take(reader,1)[0]
    if typ == 0:
        require(root == native.EMPTY and not reader.read(1), 'incorrect empty logical proof')
        return None
    key = route(name)
    address = layout.address(name, key)
    result = None
    if typ == 3:
        spec = Test.prefix(reader, layout.bits)
        require(spec.kind == 1 and spec.choose(layout,address) < 0, 'wrong vacant digit')
        digest = spec.digest(layout, [take(reader,32) for _ in range(spec.arity)])
        verify_blocks = 2
    else:
        require(typ in (1,2), 'invalid logical point terminal')
        actual = key if typ == 1 else int.from_bytes(take(reader,32),'big')
        require(typ == 1 or actual != key, 'incorrect neighbor')
        head = Head(natural(reader), natural(reader), take(reader,32))
        digest = native.leaf(actual,head).digest
        result = head if typ == 1 else None
        verify_blocks = 2
    depth = natural(reader)
    require(depth <= len(wire)//32, 'impossible logical path length')
    hits = 0
    for _ in range(depth):
        tag = take(reader,1)[0]
        if FULL <= tag <= FULL+4:
            bit = natural(reader)
            require(bit%2 == 0 and bit+1 < layout.bits, 'invalid full digit')
            spec = Test(1,bit,masks=MASKS)
            slot = spec.choose(layout,address)
            selected = tag-FULL-1
            if selected == slot:
                _,outer = hot_rules(bit,slot)
                digest = outer_hash(layout,outer,slot,digest,take(reader,32))
                hits += 1
                verify_blocks += 2
                continue
            children = tuple(digest if j == slot else take(reader,32) for j in range(4))
            if selected >= 0:
                complement,outer = hot_rules(bit,selected)
                rest = complement.digest(layout, children[:selected]+children[selected+1:])
                digest = outer_hash(layout,outer,selected,children[selected],rest)
                verify_blocks += 4
            else:
                digest = spec.digest(layout,children)
                verify_blocks += 3
        else:
            reader.seek(-1,1)
            spec = Test.prefix(reader,layout.bits)
            require(spec.kind in (0,1) and spec.arity < 4, 'wrong sparse digit instruction')
            slot = spec.choose(layout,address)
            require(slot >= 0, 'path follows an empty digit')
            digest = spec.digest(layout,[digest if j == slot else take(reader,32) for j in range(spec.arity)])
            verify_blocks += 2
    require(digest == root and not reader.read(1), 'incorrect logical root or unused input')
    if statistics is not None:
        statistics.update(hot_hits=hits, blocks=verify_blocks)
    return result
