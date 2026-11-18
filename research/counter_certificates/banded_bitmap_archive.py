"""Historical live-row Merkle openings from level samples and packed update ranks."""

from live_row_bitmap import Opening, require
from packed_digit_runs import Bits


def balanced_heights(height, bands):
    require(type(height) is int and height >= 0 and type(bands) is int and
            1 <= bands <= max(1, height), "band geometry")
    if not height:
        return ()
    width, extra = divmod(height, bands)
    return (width+1,)*extra + (width,)*(bands-extra)


class _Node:
    __slots__ = ("children", "routes", "versions", "latest")

    def __init__(self, level, word_bits, sampled):
        self.children = [None, None] if level else ()
        self.routes = Bits(word_bits) if level else None
        self.versions = [] if sampled else None
        self.latest = None


class BandedArchive:
    def __init__(self, bitmap, bands):
        self.bitmap = bitmap
        self.heights = balanced_heights(bitmap.height, bands)
        self.sampled = {0}
        level = bitmap.height
        for width in self.heights:
            level -= width
            self.sampled.add(level)
        self.word_bits = bitmap.capacity.bit_length()
        self.tree = None
        self.pending = {}
        self.count = 0
        self.head = bitmap.empty[-1]
        self.roots = {self.head: 0}

    def consume(self, ordinal):
        require(self.pending is not None, "detached bitmap")
        page, bit = self.bitmap.address(ordinal)
        if page in self.pending:
            word = self.pending[page]
        else:
            node = self.tree
            for depth in range(self.bitmap.height-1, -1, -1):
                if node is None:
                    break
                node = node.children[(page >> depth) & 1]
            word = node.versions[-1] if node is not None else 0
        require(not word & bit, "row consumed twice")
        self.pending[page] = word | bit

    def _replace(self, node, level, page, word):
        if node is None:
            node = _Node(level, self.word_bits, level in self.sampled)
        if level == 0:
            node.latest = self.bitmap.leaf(word)
            node.versions.append(word)
        else:
            side = (page >> (level-1)) & 1
            node.routes.append(side, 1)
            node.children[side] = self._replace(node.children[side], level-1, page, word)
            left, right = node.children
            empty = self.bitmap.empty[level-1]
            node.latest = self.bitmap.join(left.latest if left else empty,
                                           right.latest if right else empty)
            if node.versions is not None:
                node.versions.append(node.latest)
        return node

    def publish(self):
        require(self.pending is not None, "detached bitmap")
        if self.pending:
            for page, word in self.pending.items():
                self.tree = self._replace(self.tree, self.bitmap.height, page, word)
            self.count += len(self.pending)
            self.head = self.tree.latest
            self.roots[self.head] = self.count
            self.pending.clear()
        return self.head

    def detach(self):
        require(self.pending is not None and not self.pending, "unpublished or detached bitmap")
        self.pending = None
        stack = [self.tree] if self.tree else []
        while stack:
            node = stack.pop()
            node.latest = None
            stack.extend(child for child in node.children if child is not None)

    @staticmethod
    def _split(node, count):
        if not count:
            return (None, 0), (None, 0)
        right = node.routes.rank1(count)
        return (node.children[0], count-right), (node.children[1], right)

    def _digest(self, level, node, count):
        if not count:
            return self.bitmap.empty[level]
        if level == 0:
            return self.bitmap.leaf(node.versions[count-1])
        if node.versions is not None:
            return node.versions[count-1]
        left, right = self._split(node, count)
        return self.bitmap.join(self._digest(level-1, *left), self._digest(level-1, *right))

    def open(self, root, ordinals):
        count = self.roots[root]
        masks = self.bitmap.masks(ordinals)
        if not masks:
            return Opening((), ())
        levels = self.bitmap.plan(masks)
        words, siblings = [], []

        def visit(level, index, node, local):
            if index not in levels[level]:
                siblings.append(self._digest(level, node, local))
            elif level == 0:
                words.append(node.versions[local-1] if local else 0)
            else:
                left, right = self._split(node, local)
                visit(level-1, 2*index, *left)
                visit(level-1, 2*index+1, *right)

        visit(self.bitmap.height, 0, self.tree, count)
        return Opening(tuple(words), tuple(siblings))
