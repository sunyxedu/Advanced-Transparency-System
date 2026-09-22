"""A symbolic complete-history archive with implicit physical subtree IDs.

Only aligned mixed-radix perfect nodes are interned. Other nodes retain exact
children and summaries. This is an executable storage/accounting diagnostic;
Python object memory and scans are not claimed as a production layout.
"""
from reference import sized, topology, stream


def physical_id(height, index):
    assert height >= 0 and index >= 0
    return ((2*index+1) << height) << 1


def coordinate(node):
    assert node > 0 and node & 1 == 0
    value = node >> 1
    height = (value & -value).bit_length()-1
    return height, value >> (height+1)


class NodeView:
    """The frozen stack comparator asks for a node's immutable children."""
    def __init__(self, archive):
        self.archive = archive

    def __len__(self):
        return self.archive.materialized

    def __getitem__(self, node):
        if node & 1:
            return self.archive.meta[node >> 1][1]
        height, index = coordinate(node)
        if not height:
            return 'leaf', index
        arity = self.archive.profile.arity(height)
        return tuple(physical_id(height-1, index*arity+j) for j in range(arity))


class Archive:
    def __init__(self, profile, context=bytes([203])*32, hashing=False):
        self.profile, self.context, self.hashing = profile, context, hashing
        self.physical, self.meta, self.roots = [], [], []
        self.nodes = NodeView(self)
        self.materialized = self.blocks = self.reused = self.early = 0
        self.counts = {}
        self.requests = self.max_ahead = 0
        self.n = 0

    def _pool(self, height):
        while len(self.physical) <= height:
            self.physical.append([])
        return self.physical[height]

    def _new(self, arity):
        self.materialized += 1
        self.counts[arity] = self.counts.get(arity, 0)+1
        if arity:
            # Exact prefix-size branch encoding: 105/161/217 bytes.
            self.blocks += (1+8*(arity-1)+48*arity+17+127)//128

    def leaf(self, index):
        assert index == self.n
        digest = sized.leaf(self.context, index.to_bytes(8, 'big')).digest if self.hashing else None
        self._pool(0).append(digest)
        self.n += 1
        self._new(0)
        return physical_id(0, index)

    def size(self, node):
        return self.meta[node >> 1][0].size if node & 1 else self.profile.width(coordinate(node)[0])

    def summary(self, node):
        if node & 1:
            return self.meta[node >> 1][0]
        height, index = coordinate(node)
        return sized.Summary(self.profile.width(height), self.physical[height][index])

    def join(self, children):
        self.requests += 1
        arity = len(children)
        assert 2 <= arity <= 4
        candidate = None
        if all(x & 1 == 0 for x in children):
            height, first = coordinate(children[0])
            if arity == self.profile.arity(height+1) and first % arity == 0:
                if all(coordinate(x) == (height, first+j) for j,x in enumerate(children)):
                    candidate = height+1, first//arity
        if candidate is not None:
            height, index = candidate
            pool = self._pool(height)
            assert index <= len(pool), ('nonsequential materialization', self.n, candidate, len(pool))
            if index < len(pool):
                self.reused += 1
                return physical_id(height, index)
        summary = sized.join(tuple(self.summary(x) for x in children)) if self.hashing else sized.Summary(sum(self.size(x) for x in children), None)
        self._new(arity)
        if candidate is None:
            assert arity == 2, 'scheduled nonbinary joins are aligned physical nodes'
            node = (len(self.meta) << 1) | 1
            self.meta.append((summary, tuple(children)))
            return node
        height, index = candidate
        pool.append(summary.digest)
        completed = self.profile.completed(self.n, height)
        ahead = len(pool)-completed
        assert 0 <= ahead <= 1
        self.max_ahead = max(self.max_ahead, ahead)
        self.early += int(ahead == 1)
        return physical_id(height, index)

    def tree(self, node, profile):
        if node & 1 == 0:
            height, index = coordinate(node)
            return topology.perfect(index*profile.width(height), height, profile)
        return topology.join(tuple(self.tree(x, profile) for x in self.nodes[node]))

    def checkpoint(self, n, kind):
        raw = self.summary(self.roots[n-1]) if n else sized.empty(self.context)
        return sized.wrap(self.context, self.profile.low_radix, self.profile.low_levels, kind, raw)

    def inclusion(self, n, index):
        assert 0 <= index < n <= self.n
        node, at, steps = self.roots[n-1], index, []
        while self.size(node) > 1:
            children = self.nodes[node]
            slot = 0
            while at >= self.size(children[slot]):
                at -= self.size(children[slot])
                slot += 1
            steps.append((slot, tuple(self.summary(x) for j,x in enumerate(children) if j != slot)))
            node = children[slot]
        assert at == 0
        return sized.Inclusion(tuple(reversed(steps)))

    def consistency(self, m, n):
        assert 0 <= m <= n <= self.n
        if m == 0 or m == n:
            return sized.Consistency()
        old, new, cut = [self.roots[m-1]], [self.roots[n-1]], []
        while old:
            a, b = self.summary(old[-1]), self.summary(new[-1])
            if a == b:
                cut.append(a)
                old.pop()
                new.pop()
            else:
                stack = old if a.size >= b.size else new
                stack.extend(reversed(self.nodes[stack.pop()]))
        prefix = len(cut)
        cut.extend(self.summary(x) for x in reversed(new))
        def closing(node, pieces):
            at, out = 0, []
            def visit(current):
                nonlocal at
                if at < len(pieces) and self.summary(current) == pieces[at]:
                    at += 1
                    out.append(0)
                else:
                    for child in self.nodes[current]:
                        visit(child)
                    out.append(len(self.nodes[current]))
            visit(node)
            assert at == len(pieces)
            return tuple(out)
        return sized.Consistency(tuple(cut), closing(self.roots[m-1], cut[:prefix]), closing(self.roots[n-1], cut))

    def payload_bytes(self):
        return 48*sum(map(len, self.physical))+72*len(self.meta)+8*len(self.roots)


class Stream(stream.Stream):
    def __init__(self, profile, kind, hashing=False):
        super().__init__(profile, kind)
        self.archive = Archive(profile, hashing=hashing)

    def append(self):
        super().append()
        self.archive.roots.append(self.root)
