"""Causal additive FRI scheduling with a retained suffix and streamed paths.

Exact transcript diagnostic only: tiny fields, a bespoke hash transcript and
a constant terminal polynomial. This is not a secure Fractal/PQ backend.
The supplied initial-oracle source owns its real work and workspace costs.
"""

from dataclasses import dataclass
from hashlib import sha256, shake_256

from .counted_history import require
from .recomputed_lde import AdditiveBasis
from .streamed_merkle import MerkleStream, Opening, scan, verify_opening


def integer(value):
    data = value.to_bytes(max(1, (value.bit_length() + 7) // 8), 'big')
    return len(data).to_bytes(4, 'big') + data


def points(vectors, shift):
    """Canonical binary order, with no full point table."""
    prefixes, running = [], 0
    for v in vectors:
        running ^= v
        prefixes.append(running)
    size, current = 1 << len(vectors), shift
    for i in range(size):
        yield current
        following = i + 1
        if following < size:
            current ^= prefixes[(following & -following).bit_length() - 1]


@dataclass(frozen=True)
class Domain:
    vectors: tuple
    shift: int
    inverse: int

    @property
    def size(self):
        return 1 << len(self.vectors)

    def point(self, index):
        require(type(index) is int and 0 <= index < self.size, 'domain index')
        x = self.shift
        for j, v in enumerate(self.vectors):
            if index >> j & 1:
                x ^= v
        return x


def domains(field, vectors, shift, folds):
    AdditiveBasis(field, vectors)  # Validate independence; public setup is real work.
    require(type(shift) is int and 0 <= shift < field.size, 'domain shift')
    require(type(folds) is int and 1 <= folds <= len(vectors), 'fold count')
    out, vectors = [], tuple(vectors)
    for depth in range(folds + 1):
        out.append(Domain(vectors, shift, field.inv(vectors[0]) if depth < folds else 0))
        if depth < folds:
            e = vectors[0]
            vectors = tuple(field.mul(v, v ^ e) for v in vectors[1:])
            shift = field.mul(shift, shift ^ e)
    return tuple(out)


def fold(field, domain, source, challenge, stats=None):
    require(type(challenge) is int and 0 <= challenge < field.size, 'fold challenge')
    stream, missing = iter(source), object()
    for x in points(domain.vectors[1:], domain.shift):
        left, right = next(stream, missing), next(stream, missing)
        require(all(type(v) is int and 0 <= v < field.size for v in (left, right)),
                'fold source value or length')
        if stats is not None:
            stats['fold_pairs'] += 1
        yield left ^ field.mul(field.mul(x ^ challenge, domain.inverse), left ^ right)
    require(next(stream, missing) is missing, 'long fold source')


@dataclass(frozen=True)
class Proof:
    roots: tuple
    final: int
    openings: tuple


class CachedFRI:
    def __init__(self, field, vectors, shift, folds, cache_log, queries, context):
        self.field, self.domains = field, domains(field, vectors, shift, folds)
        self.ell, self.folds = len(vectors), folds
        require(type(cache_log) is int and self.ell - folds <= cache_log <= self.ell,
                'cache must hold terminal word')
        require(type(queries) is int and queries > 0 and type(context) is bytes, 'FRI profile')
        self.queries, self.cache, self.cut = queries, 1 << cache_log, self.ell - cache_log
        self.width = (field.bits + 7) // 8
        # Cache size deliberately has no effect on the public transcript.
        description = (integer(len(context)) + context + integer(field.modulus)
                       + integer(self.ell) + integer(folds) + integer(queries)
                       + integer(shift) + b''.join(integer(v) for v in vectors))
        self.profile = sha256(b'cached-fri-diagnostic-v1' + description).digest()
        self.stats = {}

    def layer_context(self, depth):
        return self.profile + integer(depth)

    def challenge(self, state, root):
        require(type(root) is bytes and len(root) == 32, 'FRI root')
        state = sha256(b'root' + state + root).digest()
        value = int.from_bytes(shake_256(b'challenge' + state).digest(self.width), 'big')
        value &= self.field.size - 1
        return sha256(b'challenge-bound' + state + integer(value)).digest(), value

    def queries_after(self, state, final):
        require(type(final) is int and 0 <= final < self.field.size, 'terminal coefficient')
        state = sha256(b'terminal' + state + integer(final)).digest()
        mask = (1 << (self.ell - 1)) - 1
        width = max(1, (self.ell + 6) // 8)
        return tuple(2 * (int.from_bytes(shake_256(b'query' + state + integer(i)).digest(width), 'big')
                          & mask) for i in range(self.queries))

    def transcript(self, roots, final):
        require(type(roots) is tuple and len(roots) == self.folds, 'FRI roots frame')
        state, challenges = self.profile, []
        for root in roots:
            state, value = self.challenge(state, root)
            challenges.append(value)
        return tuple(challenges), self.queries_after(state, final)

    @staticmethod
    def targets(queries, depth):
        return tuple(sorted({(i >> depth) ^ bit for i in queries
                             for bit in (0, 1)}))

    def fresh(self, source):
        stream, missing = iter(source()), object()
        self.stats['initial_passes'] += 1
        for _ in range(1 << self.ell):
            value = next(stream, missing)
            require(type(value) is int and 0 <= value < self.field.size, 'initial source value or length')
            self.stats['initial_values'] += 1
            yield value
        require(next(stream, missing) is missing, 'long initial source')

    def add_hash_stats(self, stats):
        for name in ('leaf_hashes', 'branch_hashes', 'path_digests'):
            self.stats[name] += stats[name]

    def prove(self, source):
        self.stats = dict(initial_passes=0, initial_values=0, fold_pairs=0, cached_values=0,
                          cached_words=0, leaf_hashes=0, branch_hashes=0, path_digests=0,
                          simultaneous_early_observers=0)
        memo, roots, challenges, state = {}, [], [], self.profile
        for depth, domain in enumerate(self.domains):
            if depth <= self.cut:
                stream = self.fresh(source)
                for j in range(depth):
                    stream = fold(self.field, self.domains[j], stream, challenges[j], self.stats)
            else:
                stream = fold(self.field, self.domains[depth - 1], iter(memo[depth - 1]),
                              challenges[depth - 1], self.stats)
            observer = None
            if depth < self.folds:
                observer = MerkleStream(self.layer_context(depth), domain.size, self.width)
                stream = observer.tap(stream)
            if depth >= self.cut:
                memo[depth] = tuple(stream)
                require(len(memo[depth]) == domain.size, 'cached word length')
                self.stats['cached_values'] += domain.size
                self.stats['cached_words'] += 1
            else:
                for _ in stream:
                    pass
            if observer is not None:
                root = observer.result[0]
                self.add_hash_stats(observer.stats)
                roots.append(root)
                state, challenge = self.challenge(state, root)
                challenges.append(challenge)
        final = memo[self.folds][0]
        require(all(v == final for v in memo[self.folds]), 'terminal degree is not zero')
        queries = self.queries_after(state, final)
        openings = [None] * self.folds
        if self.cut:
            observers, stream = [], self.fresh(source)
            for depth in range(self.cut + 1):
                if depth < self.folds:
                    targets = self.targets(queries, depth) if depth < self.cut else ()
                    observer = MerkleStream(self.layer_context(depth), self.domains[depth].size,
                                            self.width, targets)
                    observers.append(observer)
                    stream = observer.tap(stream)
                if depth < self.cut:
                    stream = fold(self.field, self.domains[depth], stream,
                                  challenges[depth], self.stats)
            for value in stream:
                if self.cut == self.folds:
                    require(value == final, 'terminal reset mismatch')
            self.stats['simultaneous_early_observers'] = len(observers)
            for depth, observer in enumerate(observers):
                root, paths = observer.result
                require(root == roots[depth], 'initial source reset mismatch')
                self.add_hash_stats(observer.stats)
                if depth < self.cut:
                    openings[depth] = paths
            del observers, observer, stream
        for depth in range(self.cut, self.folds):
            (root, paths), stats = scan(self.layer_context(depth), self.domains[depth].size,
                                       self.width, iter(memo[depth]), self.targets(queries, depth))
            require(root == roots[depth], 'cached word root mismatch')
            openings[depth] = paths
            self.add_hash_stats(stats)
        return Proof(tuple(roots), final, tuple(openings))

    def verify(self, proof, pinned_root):
        require(type(proof) is Proof and type(proof.openings) is tuple
                and len(proof.openings) == self.folds, 'FRI proof frame')
        challenges, queries = self.transcript(proof.roots, proof.final)
        require(proof.roots[0] == pinned_root, 'initial root pin')
        values = []
        for depth, paths in enumerate(proof.openings):
            targets = self.targets(queries, depth)
            require(type(paths) is tuple and len(paths) == len(targets)
                    and all(type(p) is Opening and p.index == i for p, i in zip(paths, targets)),
                    'FRI opening positions')
            found = {}
            for path in paths:
                value = verify_opening(self.layer_context(depth), self.domains[depth].size,
                                       self.width, proof.roots[depth], path)
                require(value < self.field.size, 'field leaf')
                found[path.index] = value
            values.append(found)
        for query in queries:
            for depth, challenge in enumerate(challenges):
                position, domain = query >> depth, self.domains[depth]
                low = position & ~1
                left, right = values[depth][low], values[depth][low + 1]
                result = left ^ self.field.mul(self.field.mul(domain.point(low) ^ challenge,
                                                            domain.inverse), left ^ right)
                expected = (values[depth + 1][position >> 1]
                            if depth + 1 < self.folds else proof.final)
                require(result == expected, 'FRI fold consistency')
        return True
