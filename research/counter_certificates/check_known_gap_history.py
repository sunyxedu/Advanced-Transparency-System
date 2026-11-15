#!/usr/bin/env python3
"""Known predecessor/successor insertion with ordinary historical search pages.

Standard red-black insertion and one-modification node copying; no hashes or
new persistence primitive. The standalone driver supplies gap handles from
an explicit oracle. A separate current locator can provide the same interface.
All old queries run after current colors, parents and root are discarded.
"""

import argparse
from bisect import bisect_left
from dataclasses import dataclass
import hashlib
import inspect
import ast
import json
from pathlib import Path
import random
import textwrap


@dataclass(frozen=True)
class Record:
    key: int
    slot: int


@dataclass(eq=False)
class Page:
    record: Record
    born: int
    left: object = None
    right: object = None
    change: object = None

    def get(self, field, version):
        assert self.born <= version
        if self.change is not None:
            stamp, name, value = self.change
            if stamp <= version and field == name:
                return value
        return getattr(self, field)


@dataclass(eq=False)
class Live:
    record: Record
    page: Page
    parent: object = None
    left: object = None
    right: object = None
    red: bool = True

    @property
    def key(self):
        return self.record.key

    @property
    def slot(self):
        return self.record.slot


@dataclass(frozen=True)
class History:
    roots: tuple

    def find(self, version, key):
        if type(version) is not int or not 0 <= version < len(self.roots):
            raise ValueError('unknown historical version')
        node, predecessor, steps = self.roots[version], None, 0
        while node is not None:
            steps += 1
            if key == node.record.key:
                return node.record.slot, predecessor, steps
            if key < node.record.key:
                node = node.get('left', version)
            else:
                predecessor = node.record.slot
                node = node.get('right', version)
        return None, predecessor, steps


class KnownGapMap:
    def __init__(self, key_bits=256, word_bits=64):
        self.key_limit, self.limit = 1 << key_bits, 1 << word_bits
        self.root, self.version, self.distinct = None, 0, 0
        self.pages, self.roots = [], [None]
        self.pointer_writes = self.copies = self.occupied = 0
        self.rotations = self.repairs = self.recolors = 0
        self.gap_reads = self.max_gap_reads = self.max_copy_chain = 0

    def page(self, record, left=None, right=None):
        page = Page(record, self.version, left, right)
        self.pages.append(page)
        return page

    def write(self, node, field, target):
        self.pointer_writes += 1
        copied = 0
        while node is not None:
            old = node.page
            if old.get(field, self.version) is target:
                break
            if old.change is None:
                old.change = self.version, field, target
                self.occupied += 1
                break
            if old.change[:2] == (self.version, field):
                old.change = self.version, field, target
                break
            left, right = old.get('left', self.version), old.get('right', self.version)
            node.page = self.page(old.record, target if field == 'left' else left,
                                  target if field == 'right' else right)
            self.copies += 1
            copied += 1
            self.occupied -= 1
            parent = node.parent
            if parent is None:
                break
            field = 'left' if parent.left is node else 'right'
            assert getattr(parent, field) is node
            node, target = parent, node.page
        self.max_copy_chain = max(self.max_copy_chain, copied)
        assert self.occupied >= 0 and self.copies <= self.pointer_writes

    def rotate(self, x, left):
        side, other = ('right', 'left') if left else ('left', 'right')
        y, parent = getattr(x, side), x.parent
        field = None if parent is None else 'left' if parent.left is x else 'right'
        middle = getattr(y, other)
        setattr(x, side, middle)
        if middle is not None:
            middle.parent = x
        y.parent = parent
        if parent is None:
            self.root = y
        else:
            setattr(parent, field, y)
        setattr(y, other, x)
        x.parent = y
        self.write(x, side, None if middle is None else middle.page)
        self.write(y, other, x.page)
        if parent is not None:
            self.write(parent, field, y.page)
        self.rotations += 1

    def attachment(self, predecessor, successor):
        """No search down the tree, including at a new global minimum."""
        if self.root is None:
            assert predecessor is None and successor is None
            return None, None, 0
        if predecessor is None:
            assert successor is not None and successor.left is None
            return successor, 'left', 1
        if predecessor.right is None:
            return predecessor, 'right', 1
        assert successor is not None and successor.left is None
        return successor, 'left', 2

    def advance(self, key, slot, found=None, predecessor=None, successor=None):
        if type(key) is not int or not 0 <= key < self.key_limit:
            raise ValueError('invalid canonical key')
        if type(slot) is not int or not 0 <= slot < self.limit:
            raise ValueError('invalid stable slot')
        reserve = 1+7*(2*(self.distinct+2).bit_length()+2)
        if self.version+1 >= self.limit or len(self.pages)+reserve >= self.limit:
            raise ValueError('finite helper capacity exhausted')
        if found is not None:
            assert found.key == key and found.slot == slot
            parent = field = None
            reads = 0
        else:
            assert predecessor is None or predecessor.key < key
            assert successor is None or key < successor.key
            parent, field, reads = self.attachment(predecessor, successor)
        before_rotations = self.rotations
        self.version += 1
        self.gap_reads += reads
        self.max_gap_reads = max(self.max_gap_reads, reads)
        if found is None:
            record = Record(key, slot)
            node = Live(record, self.page(record), parent)
            self.distinct += 1
            if parent is None:
                self.root = node
            else:
                setattr(parent, field, node)
                self.write(parent, field, node.page)
            z = node
            while z.parent is not None and z.parent.red:
                self.repairs += 1
                parent, grand = z.parent, z.parent.parent
                left = parent is grand.left
                uncle = grand.right if left else grand.left
                if uncle is not None and uncle.red:
                    parent.red = uncle.red = False
                    grand.red = True
                    z = grand
                    self.recolors += 1
                else:
                    if z is (parent.right if left else parent.left):
                        z = parent
                        self.rotate(z, left)
                    parent, grand = z.parent, z.parent.parent
                    parent.red, grand.red = False, True
                    self.rotate(grand, not left)
            self.root.red = False
        else:
            node = found
        self.roots.append(self.root.page)
        assert self.rotations-before_rotations <= 2
        assert len(self.pages) == self.distinct+self.copies
        assert self.pointer_writes <= 7*self.distinct
        assert self.repairs <= 2*self.distinct and self.recolors <= self.distinct
        return node

    def freeze(self):
        return History(tuple(self.roots))

    def audit(self):
        seen, occupied = set(), 0

        def visit(node, parent, lo, hi):
            nonlocal occupied
            if node is None:
                return 0, 1
            assert id(node) not in seen and node.parent is parent
            seen.add(id(node))
            assert (lo is None or lo < node.key) and (hi is None or node.key < hi)
            assert node.page.record is node.record
            if node.red:
                assert (node.left is None or not node.left.red) and (node.right is None or not node.right.red)
            for field in ('left', 'right'):
                child = getattr(node, field)
                assert node.page.get(field, self.version) is (None if child is None else child.page)
            occupied += node.page.change is not None
            lh, lb = visit(node.left, node, lo, node.key)
            rh, rb = visit(node.right, node, node.key, hi)
            assert lb == rb
            return 1+max(lh, rh), lb+int(not node.red)

        height, _ = visit(self.root, None, None, None)
        assert len(seen) == self.distinct and occupied == self.occupied
        assert self.root is None or not self.root.red
        assert height <= 2*(self.distinct+1).bit_length()
        assert self.max_gap_reads <= 2 and self.gap_reads <= 2*self.distinct
        assert self.copies <= self.pointer_writes <= 7*self.distinct
        assert len(self.pages) <= 8*self.distinct
        return height


def run_case(order, repeats):
    current, keys, handles, snapshots = KnownGapMap(), [], {}, [{}]
    sequence = list(order)+[order[i % len(order)] for i in range(repeats)]
    for key in sequence:
        at = bisect_left(keys, key)  # Explicit gap oracle for this component test.
        found = handles.get(key)
        pred = handles[keys[at-1]] if at else None
        succ_at = at+1 if found is not None else at
        succ = handles[keys[succ_at]] if succ_at < len(keys) else None
        slot = found.slot if found is not None else len(keys)+1
        node = current.advance(key, slot, found, pred, succ)
        if found is None:
            handles[key] = node
            keys.insert(at, key)
        snapshots.append({key: value.slot for key, value in handles.items()})
        current.audit()
    history = current.freeze()
    stats = {name: getattr(current, name) for name in ('version', 'distinct', 'pointer_writes',
             'copies', 'rotations', 'repairs', 'recolors', 'gap_reads', 'max_gap_reads', 'max_copy_chain')}
    stats['pages'] = len(current.pages)
    del current, handles
    checks, max_steps = 0, 0
    tests = sorted({0, (1 << 256)-1, *sequence, *(key+1 for key in sequence if key+1 < 1 << 256)})
    for version, expected in enumerate(snapshots):
        old_keys = sorted(expected)
        selected = tests if version in (0, 1, len(snapshots)-1) else tests[::max(1, len(tests)//12)]
        for key in selected:
            found, pred, steps = history.find(version, key)
            at = bisect_left(old_keys, key)
            assert found == expected.get(key)
            if found is None:
                assert pred == (expected[old_keys[at-1]] if at else None)
            assert steps <= 2*(len(old_keys)+1).bit_length()
            max_steps = max(max_steps, steps)
            checks += 1
    stats['old_queries'], stats['max_old_visits'] = checks, max_steps
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    syntax = ast.parse(textwrap.dedent(inspect.getsource(KnownGapMap.attachment)))
    assert not any(isinstance(node, (ast.For, ast.While)) for node in ast.walk(syntax))
    rng = random.Random(718)
    cases = []
    for size in (1, 2, 3, 16, 128, 256):
        ascending = [2*i for i in range(size)]
        shuffled = ascending.copy()
        rng.shuffle(shuffled)
        for order in (ascending, list(reversed(ascending)), shuffled,
                      [(1 << 255)+key for key in shuffled]):
            cases.append(run_case(order, min(31, size)))
    result = {'scope': 'ordinary historical helper; gap supplied by oracle; no authentication or timing claim',
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'cases': len(cases), 'old_queries': sum(x['old_queries'] for x in cases),
              'maximum_gap_pointer_reads': max(x['max_gap_reads'] for x in cases),
              'fixtures': cases}
    if args.out:
        args.out.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'fixtures'}, indent=2))


if __name__ == '__main__':
    main()
