"""Persistent one-way row flags, updated once per original publication."""

from dataclasses import dataclass
from hashlib import sha256


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Opening:
    words: tuple
    siblings: tuple


@dataclass(frozen=True, eq=False)
class Node:
    digest: bytes
    left: object = None
    right: object = None
    word: int = 0


class Bitmap:
    def __init__(self, source_context, capacity, page_bits):
        require(type(source_context) is bytes and len(source_context) == 32, "source context")
        require(all(type(x) is int and 0 < x < 2**64 and x & (x-1) == 0
                    for x in (capacity, page_bits)) and page_bits <= capacity, "geometry")
        self.capacity, self.page_bits = capacity, page_bits
        self.height = (capacity // page_bits).bit_length()-1
        self.page_bytes = (page_bits+7)//8
        self.prefix = (b'ats/live-row/bitmap/v1\0'+source_context+
                       capacity.to_bytes(8, 'big')+page_bits.to_bytes(8, 'big'))
        self.empty = [self.leaf(0)]
        for _ in range(self.height):
            self.empty.append(self.join(self.empty[-1], self.empty[-1]))

    def leaf(self, word):
        require(type(word) is int and word >= 0 and word.bit_length() <= self.page_bits, "page word")
        return sha256(self.prefix+b'L'+word.to_bytes(self.page_bytes, 'little')).digest()

    def join(self, left, right):
        return sha256(self.prefix+b'N'+left+right).digest()

    def address(self, ordinal):
        require(type(ordinal) is int and 0 <= ordinal < self.capacity, "row address")
        page, bit = divmod(ordinal, self.page_bits)
        return page, 1 << bit

    def masks(self, ordinals):
        masks = {}
        for ordinal in ordinals:
            page, bit = self.address(ordinal)
            previous = masks.get(page, 0)
            require(not previous & bit, "row consumed twice")
            masks[page] = previous | bit
        return masks

    def plan(self, pages):
        levels = [set(pages)]
        require(all(type(p) is int and 0 <= p < 1 << self.height for p in levels[0]), "page address")
        for _ in range(self.height):
            levels.append({p >> 1 for p in levels[-1]})
        return levels

    def verify(self, old_root, new_root, ordinals, proof, *, consume):
        """Open live rows at old_root; with consume, prove exactly their bits changed."""
        require(all(type(root) is bytes and len(root) == 32 for root in (old_root, new_root)), "root")
        require(type(proof) is Opening and type(proof.words) is tuple and type(proof.siblings) is tuple,
                "opening")
        masks = self.masks(ordinals)
        if not masks:
            require(old_root == new_root and proof == Opening((), ()), "empty change")
            return
        levels = self.plan(masks)
        words, siblings = iter(proof.words), iter(proof.siblings)
        end = object()

        def visit(level, index):
            if index not in levels[level]:
                sibling = next(siblings, end)
                require(type(sibling) is bytes and len(sibling) == 32, "sibling")
                return sibling, sibling
            if level == 0:
                value = next(words, end)
                old = self.leaf(value)
                require(not value & masks[index], "row already consumed")
                return old, self.leaf(value | masks[index]) if consume else old
            old_left, new_left = visit(level-1, 2*index)
            old_right, new_right = visit(level-1, 2*index+1)
            old = self.join(old_left, old_right)
            return old, self.join(new_left, new_right) if consume else old

        require(visit(self.height, 0) == (old_root, new_root), "bitmap root mismatch")
        require(next(words, end) is end and next(siblings, end) is end, "trailing opening data")


class Archive:
    def __init__(self, bitmap):
        self.bitmap = bitmap
        self.current = {}
        self.dirty = set()
        self.head = bitmap.empty[-1]
        self.roots = {self.head: None}
        self.last_nodes = 0

    def consume(self, ordinal):
        page, bit = self.bitmap.address(ordinal)
        previous = self.current.get(page, 0)
        require(not previous & bit, "row consumed twice")
        self.current[page] = previous | bit
        self.dirty.add(page)

    def detach(self):
        require(self.dirty is not None and not self.dirty, "unpublished or detached bitmap")
        self.current = self.dirty = None

    def _digest(self, node, level):
        return self.bitmap.empty[level] if node is None else node.digest

    def publish(self):
        self.last_nodes = 0
        if not self.dirty:
            return self.head
        levels = self.bitmap.plan(self.dirty)

        def copy(node, level, index):
            if index not in levels[level]:
                return node
            self.last_nodes += 1
            if level == 0:
                word = self.current[index]
                return Node(self.bitmap.leaf(word), word=word)
            left = copy(node.left if node else None, level-1, 2*index)
            right = copy(node.right if node else None, level-1, 2*index+1)
            return Node(self.bitmap.join(self._digest(left, level-1), self._digest(right, level-1)),
                        left, right)

        root = copy(self.roots[self.head], self.bitmap.height, 0)
        self.head = root.digest
        self.roots[self.head] = root
        self.dirty.clear()
        return self.head

    def open(self, root, ordinals):
        node = self.roots[root]
        masks = self.bitmap.masks(ordinals)
        if not masks:
            return Opening((), ())
        levels = self.bitmap.plan(masks)
        words, siblings = [], []

        def visit(node, level, index):
            if index not in levels[level]:
                siblings.append(self._digest(node, level))
            elif level == 0:
                words.append(node.word if node else 0)
            else:
                visit(node.left if node else None, level-1, 2*index)
                visit(node.right if node else None, level-1, 2*index+1)

        visit(node, self.bitmap.height, 0)
        return Opening(tuple(words), tuple(siblings))
