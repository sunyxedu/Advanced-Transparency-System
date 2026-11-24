"""Normalize multiple stateful-policy output streams with one evaluation per distinct native posting term."""

from dataclasses import dataclass, field

from checkpoint_manifest import Manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
import nested_postings as hist
from packed_digit_runs import require
from rfc_source_batch import aligned_widths, fold


@dataclass(eq=False, slots=True)
class Term:
    size: int
    ref: object = None
    left: object = None
    right: object = None


@dataclass(slots=True)
class Group:
    peaks: list = field(default_factory=list)
    latest: object = None


class Periods:
    def __init__(self, policy, cuts):
        self.policy = policy
        self.cuts = tuple(cuts)
        require(type(policy) is bytes and len(policy) == 32 and self.cuts and
                all(type(v) is int and 0 < v < 1 << 64 for v in self.cuts) and
                all(0 < b - a <= 1 << 20 for a, b in zip((0, *self.cuts), self.cuts)), 'invalid policy calendar')
        self.groups = {}
        self.epoch = 0
        self.begin()

    def begin(self):
        self.base = self.cuts[self.epoch - 1] if self.epoch else 0
        widths = aligned_widths(self.base, self.cuts[self.epoch])
        self.pending = iter(widths)
        self.width = next(self.pending)
        self.tile_end = self.base + self.width
        self.tiles = []

    def tile(self, p, complete):
        if p + 1 == self.tile_end:
            self.tiles.append(complete[self.width])
            self.width = next(self.pending, 0)
            self.tile_end += self.width


class SharedPostings:
    """Keep live peaks and their prospective right folds, dropping interning tables after each source row."""

    def __init__(self, policies, calendars):
        self.roles = [Periods(p, c) for p, c in zip(policies, calendars, strict=True)]
        require(self.roles and len({r.cuts[-1] for r in self.roles}) == 1, 'unequal terminal archive extents')
        self.raw_peaks = []
        self.position = 0
        self.atoms = self.carries = self.folds = self.potential = 0
        self.raw_joins = 0

    def _finish(self, term):
        if term.ref is None:
            term.ref = hist.join(self._finish(term.left), self._finish(term.right))
            term.left = term.right = None
            self.folds += 1
        return term.ref

    def append(self, body, outputs):
        p = self.position
        require(type(body) is bytes and p < self.roles[0].cuts[-1] and len(outputs) == len(self.roles),
                'wrong original row or policy vector')
        raw = TreeHash.leaf(body)
        digest, width = raw, 1
        complete = {width: digest}
        while self.raw_peaks and self.raw_peaks[-1][0] == width:
            digest = TreeHash.join(self.raw_peaks.pop()[1], digest)
            width *= 2
            complete[width] = digest
            self.raw_joins += 1
        self.raw_peaks.append((width, digest))

        # A native atom or join includes its final occurrence p. All future users of a
        # potential fold ending at p therefore have their live handles installed on this row.
        perfect = {}
        lazy = {}
        atom = None
        frames = {}
        for i, (role, labels) in enumerate(zip(self.roles, outputs, strict=True)):
            role.tile(p, complete)
            for key in sorted(set(labels)):
                require(key_bytes(key), 'invalid emitted key')
                if atom is None:
                    atom = Term(1, hist.atom(p, raw))
                    self.atoms += 1
                group = role.groups.get(key)
                if group is None:
                    group = role.groups[key] = Group()
                child = atom
                while group.peaks and group.peaks[-1].size == child.size:
                    left = group.peaks.pop()
                    pair = left, child
                    if pair not in perfect:
                        perfect[pair] = Term(2 * child.size, hist.join(left.ref, child.ref))
                        self.carries += 1
                    child = perfect[pair]
                group.peaks.append(child)
                right = child
                for left in reversed(group.peaks[:-1]):
                    pair = left, right
                    if pair not in lazy:
                        lazy[pair] = Term(left.size + right.size, left=left, right=right)
                        self.potential += 1
                    right = lazy[pair]
                group.latest = right
            if p + 1 == role.cuts[role.epoch]:
                rows = tuple((route(k), self._finish(group.latest)) for k, group in sorted(role.groups.items()))
                require(len({k for k, _ in rows}) == len(rows), 'routed full-key collision')
                frames[i] = Manifest(role.policy, role.base, p + 1 - role.base, tuple(role.tiles), rows)
                role.groups.clear()
                role.epoch += 1
                if role.epoch < len(role.cuts):
                    role.begin()
        self.position += 1
        return frames

    def root(self):
        return fold([v for _, v in self.raw_peaks])
