"""Publish a changing state chain from once-proved atomic steps at bounded proof depth."""

from dataclasses import dataclass
from enum import IntEnum

from packed_digit_runs import require
from prefix_proof_schedule import Profile, _lowbit, _peak_ends
from rfc_catalog_argument import digest32


class Stage(IntEnum):
    STEP = 0
    LOCAL = 1
    BLOCKS = 2
    PREFIX = 3


@dataclass(frozen=True)
class Claim:
    stage: Stage
    start: int
    stop: int
    before: bytes
    after: bytes


@dataclass(frozen=True)
class Receipt:
    claim: Claim
    proof: object


def join_claim(stage, pieces):
    require(type(stage) is Stage and stage != Stage.STEP and len(pieces) > 0, 'aggregation stage')
    first = pieces[0].claim
    pos, state = first.start, first.before
    for piece in pieces:
        c = piece.claim
        require(type(c) is Claim and type(c.stage) is Stage and c.stage + 1 == stage
                and type(c.start) is int and type(c.stop) is int and 0 <= c.start < c.stop
                and digest32(c.before) and digest32(c.after) and (c.start, c.before) == (pos, state),
                'noncontiguous or mistyped child')
        pos, state = c.stop, c.after
    return Claim(stage, first.start, pos, first.before, state)


def replace_peaks(peaks, piece):
    """Retain the prefix before the newly completed dyadic run."""
    i = len(peaks)
    while i and peaks[i-1].claim.stop > piece.claim.start:
        i -= 1
    return [*peaks[:i], piece]


class LivePrefix:
    """The source and aggregate callbacks prove the supplied claim under a level-specific verifier."""

    def __init__(self, block, genesis, source, aggregate):
        self.profile = Profile(block)
        require(digest32(genesis), 'genesis digest')
        self.end, self.state = 0, genesis
        self.source, self.aggregate = source, aggregate
        self.atoms, self.locals = [], []
        self.full_blocks, self.block_peaks = [], []
        self.boundary = None

    def _seal(self, stage, pieces):
        claim = join_claim(stage, pieces)
        return Receipt(claim, self.aggregate(claim, pieces))

    def advance(self, after, witness):
        require(digest32(after), 'next state digest')
        end = self.end+1
        claim = Claim(Stage.STEP, self.end, end, self.state, after)
        atom = Receipt(claim, self.source(claim, witness))
        block = self.profile.block
        width = min(_lowbit(end), block)
        first = len(self.atoms)+1-width
        local = self._seal(Stage.LOCAL, (*self.atoms[first:], atom))

        if end % block:
            peaks = replace_peaks(self.locals, local)
            self.atoms.append(atom)
            self.locals = peaks
        else:
            count = end // block
            # Only the current dyadic suffix of complete blocks is read.
            first = count - _lowbit(count)
            peak = self._seal(Stage.BLOCKS, (*self.full_blocks[first:], local))
            peaks = replace_peaks(self.block_peaks, peak)
            boundary = self._seal(Stage.PREFIX, tuple(peaks))
            # No public head changes until all three argument generations have succeeded.
            self.full_blocks.append(local)
            self.block_peaks, self.boundary, self.atoms, self.locals = peaks, boundary, [], []
        self.end, self.state = end, after

    def open(self):
        return ((self.boundary,) if self.boundary is not None else ()) + tuple(self.locals)


def verify_cover(block, genesis, end, final, pieces, verify):
    profile = Profile(block)
    require(type(end) is int and end >= 0 and digest32(genesis) and digest32(final)
            and type(pieces) is tuple, 'source endpoints')
    full, tail = divmod(end, profile.block)
    stops = ([(Stage.PREFIX, full*block)] if full else [])
    stops.extend((Stage.LOCAL, full*block+k) for k in _peak_ends(tail))
    require(len(pieces) == len(stops), 'prefix cover length')
    pos, state = 0, genesis
    for (stage, stop), piece in zip(stops, pieces):
        require(type(piece) is Receipt and type(piece.claim) is Claim, 'prefix receipt')
        c = piece.claim
        require(c.stage is stage and type(c.start) is int and type(c.stop) is int
                and (c.start, c.stop, c.before) == (pos, stop, state)
                and digest32(c.after), 'prefix verifier type or endpoints')
        verify(c, piece.proof)
        pos, state = stop, c.after
    require((pos, state) == (end, final), 'unexpected terminal state')


def batch_counts(n, block):
    """Exact cumulative input counts per stage, without allocating or enumerating receipts."""
    Profile(block)
    require(type(n) is int and n >= 0, 'prefix length')
    full = n // block

    def widths(k, height):
        return k + sum((1 << (i-1))*(k >> i) for i in range(1, height+1))

    high = 0
    for i in range(full.bit_length()):
        half = 1 << i
        periods, rem = divmod(full+1, 2*half)
        high += periods*half + max(0, rem-half)
    return (n, widths(n, block.bit_length()-1), widths(full, full.bit_length()), high)
