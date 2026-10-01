"""Exact diagnostic for literal historical Merkle-node caching, not a log backend.

The tree and cache subset are fixed. Missing old hashes are recursively rebuilt
from cached historical hashes or historical leaf digests. Python containers and
the ephemeral full current tree are not claimed to be succinct implementations.
"""

from dataclasses import dataclass
from hashlib import sha256


@dataclass(frozen=True)
class Tree:
    children: tuple
    parents: tuple
    spans: tuple
    leaves: tuple
    root: int

    @property
    def proper_internal(self):
        return tuple(i for i, pair in enumerate(self.children)
                     if pair is not None and i != self.root)

    def path(self, position):
        if not 0 <= position < len(self.leaves):
            raise ValueError("invalid leaf position")
        node = self.leaves[position]
        while node != self.root:
            parent = self.parents[node]
            left, right = self.children[parent]
            yield parent, right if node == left else left, node == left
            node = parent


def make_tree(shape):
    """A leaf is None; a branch is an ordered pair of shapes."""
    children, parents, spans, leaves = [], [], [], []

    def visit(part):
        start = len(leaves)
        if part is None:
            node = len(children)
            children.append(None)
            parents.append(None)
            leaves.append(node)
        else:
            if not isinstance(part, tuple) or len(part) != 2:
                raise ValueError("invalid binary shape")
            left, right = visit(part[0]), visit(part[1])
            node = len(children)
            children.append((left, right))
            parents.append(None)
            parents[left] = parents[right] = node
        spans.append((start, len(leaves)))
        return node

    root = visit(shape)
    return Tree(tuple(children), tuple(parents), tuple(spans), tuple(leaves), root)


def perfect_tree(height):
    if height < 0:
        raise ValueError("negative tree height")
    shape = None
    for _ in range(height):
        shape = (shape, shape)
    return make_tree(shape)


def leaf_hash(value):
    return sha256(b"\x00" + value).digest()


def parent_hash(left, right):
    return sha256(b"\x01" + left + right).digest()


def full_digests(tree, values):
    if len(values) != len(tree.leaves):
        raise ValueError("wrong value count")
    result = []
    for node, pair in enumerate(tree.children):
        if pair is None:
            result.append(leaf_hash(values[tree.spans[node][0]]))
        else:
            result.append(parent_hash(result[pair[0]], result[pair[1]]))
    return result


def verify_path(tree, position, value, proof, root):
    if not 0 <= position < len(tree.leaves):
        return False
    path = tuple(tree.path(position))
    if len(path) != len(proof) or any(len(h) != 32 for h in proof):
        return False
    digest = leaf_hash(value)
    for (_, _, is_left), sibling in zip(path, proof):
        digest = (parent_hash(digest, sibling) if is_left
                  else parent_hash(sibling, digest))
    return digest == root


def validate_cache(tree, cached):
    cached = frozenset(cached)
    if not cached <= frozenset(tree.proper_internal):
        raise ValueError("only proper internal nodes may be cached")
    return cached


@dataclass
class ProofWork:
    leaf_reads: int = 0
    cached_reads: int = 0
    parent_hashes: int = 0
    version_comparisons: int = 0
    path_steps: int = 0

    @property
    def terminal_reads(self):
        return self.leaf_reads + self.cached_reads


@dataclass(frozen=True)
class UpdateWork:
    leaf_versions: int
    cached_versions: int
    root_versions: int
    parent_hashes: int
    leaf_hash_bytes: int


class Archive:
    """Retains leaf versions, selected hash versions, and every root digest."""

    def __init__(self, tree, values, cached):
        self.tree = tree
        self.cached = validate_cache(tree, cached)
        self.current = full_digests(tree, values)
        self.roots = [self.current[tree.root]]
        self.histories = {node: [(0, self.current[node])]
                          for node in self.cached | frozenset(tree.leaves)}

    def update(self, position, value):
        path = tuple(self.tree.path(position))
        version = len(self.roots)
        node = self.tree.leaves[position]
        self.current[node] = leaf_hash(value)
        self.histories[node].append((version, self.current[node]))
        retained = 0
        for parent, _, _ in path:
            left, right = self.tree.children[parent]
            self.current[parent] = parent_hash(self.current[left], self.current[right])
            if parent in self.cached:
                self.histories[parent].append((version, self.current[parent]))
                retained += 1
        self.roots.append(self.current[self.tree.root])
        return UpdateWork(1, retained, 1, len(path), len(value) + 1)

    def _read_version(self, node, version, work):
        entries = self.histories[node]
        lo, hi = 0, len(entries)
        while lo < hi:
            mid = (lo + hi) // 2
            work.version_comparisons += 1
            if entries[mid][0] <= version:
                lo = mid + 1
            else:
                hi = mid
        return entries[lo - 1][1]

    def prove(self, version, position):
        if not 0 <= version < len(self.roots):
            raise ValueError("unknown version")
        path = tuple(self.tree.path(position))
        work = ProofWork(path_steps=len(path))

        def digest(node):
            pair = self.tree.children[node]
            if pair is None:
                work.leaf_reads += 1
                return self._read_version(node, version, work)
            if node in self.cached:
                work.cached_reads += 1
                return self._read_version(node, version, work)
            left, right = digest(pair[0]), digest(pair[1])
            work.parent_hashes += 1
            return parent_hash(left, right)

        return tuple(digest(sibling) for _, sibling, _ in path), work

    def retained_counts(self):
        return {
            "leaf_versions": sum(len(self.histories[node]) for node in self.tree.leaves),
            "cached_versions": sum(len(self.histories[node]) for node in self.cached),
            "root_versions": len(self.roots),
            "ephemeral_hashes": len(self.current),
        }


@dataclass(frozen=True)
class ContractedCosts:
    depths: tuple
    reads: tuple
    degrees: tuple


def contracted_costs(tree, cached):
    """Counts using contracted-tree degrees, independently of hash reconstruction."""
    cached = validate_cache(tree, cached)
    retained = cached | frozenset(tree.leaves) | {tree.root}
    degree = {}
    for node in cached | {tree.root}:
        if tree.children[node] is None:
            continue
        pending = list(tree.children[node])
        terminals = 0
        while pending:
            child = pending.pop()
            if child in retained:
                terminals += 1
            else:
                pending.extend(tree.children[child])
        degree[node] = terminals
    depths, reads = [], []
    for leaf in tree.leaves:
        depth = count = 0
        node = tree.parents[leaf]
        while node is not None:
            if node in degree:
                depth += 1
                count += degree[node] - 1
            node = tree.parents[node]
        depths.append(depth)
        reads.append(count)
    return ContractedCosts(tuple(depths), tuple(reads), tuple(sorted(degree.items())))


def optimal_layer_reads(height, bands):
    """Exact minimum over positive integer gaps, without constructing a tree."""
    if not 1 <= bands <= height:
        raise ValueError("require 1 <= bands <= height")
    small, larger = divmod(height, bands)
    return ((bands - larger) * (1 << small)
            + larger * (1 << (small + 1)) - bands)
