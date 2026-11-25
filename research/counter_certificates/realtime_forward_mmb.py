"""Causal publisher of the forward-bagged Merkle Mountain Belt of Cevallos et al., section 4."""

from hashlib import sha256

from delayed_run_schedule import promotion
from entropy_ready_fold import PrefixMarks
from packed_digit_runs import require


DEFAULT = bytes(32)


def merkle_join(left, right):
    return sha256(left+right).digest()


class Publisher:
    """Input leaf digests have already been computed. Keeps four cells per height per ring."""
    def __init__(self, *, default=DEFAULT, join=merkle_join):
        require(len(default) == 32, 'invalid unary-node default')
        self.default, self.join = default, join
        self.raw = PrefixMarks()
        self.prefix = PrefixMarks()
        self.n = 0
        self.head = default
        self.work = 0
        self.prefix[1,1] = default

    def _pair(self, left, right):
        self.work += 1
        return self.join(left, right)

    def _mountain(self, start, width):
        half = width//2
        self.raw[start,width] = self._pair(self.raw[start,half], self.raw[start+half,half])

    def _base(self, target, low):
        if target == low:
            self.prefix[target,low] = self.default
        else:
            end = target-low
            self.prefix[target,low] = self._pair(self.prefix[end,2*low], self.raw[target-3*low,2*low])

    def append(self, leaf):
        require(type(leaf) is bytes and len(leaf) == 32 and self.n+1 < 1 << 64, 'invalid native leaf')
        old_work = self.work
        self.raw[self.n,1] = leaf
        self.n += 1
        stamp = self.n+1
        low = stamp & -stamp
        if (stamp//low) % 8 == 3 and stamp >= 11*low:
            self._mountain(stamp-11*low, 8*low)
        scheduled = promotion(stamp,stamp)
        if scheduled is not None and scheduled.width < 8:
            self._mountain(scheduled.start, scheduled.width)

        future = stamp+low
        width = 2*low
        future_low = future & -future
        if future_low >= 2*width:
            if future_low == 2*width:
                self._base(future, future_low)
            self.prefix[future,width] = self._pair(self.prefix[future,2*width], self.raw[future-2*width,width])
        if low <= 2:
            self._base(stamp, low)
        if low >= 2:
            self.prefix[stamp,1] = self._pair(self.prefix[stamp,2], leaf)
        self.head = self.prefix[stamp,1]
        require(self.work-old_work <= 6, 'exceeded the native non-leaf hash bound')
        return self.head


class Ordinary:
    """Literal U-MMB append with its rightmost merge, followed by section 4.2 partial rebagging."""
    def __init__(self, *, default=DEFAULT, join=merkle_join):
        self.join = join
        self.peaks, self.chain = [], [default]
        self.work = 0

    def append(self, leaf):
        self.peaks.append((1,leaf))
        first = len(self.peaks)-1
        while first and self.peaks[first-1][0] != self.peaks[first][0]:
            first -= 1
        if first:
            left, right = self.peaks[first-1], self.peaks[first]
            self.peaks[first-1:first+1] = [(left[0]+right[0],self.join(left[1],right[1]))]
            self.work += 1
            first -= 1
        else:
            first = len(self.peaks)-1
        del self.chain[first+1:]
        for _, peak in self.peaks[first:]:
            self.chain.append(self.join(self.chain[-1],peak))
            self.work += 1
        return self.chain[-1]


class TightPublisher:
    """The same F-MMB root with at most three non-leaf hashes per genuine append."""
    def __init__(self, *, default=DEFAULT, join=merkle_join, mountain_at=None):
        require(len(default) == 32, 'invalid unary-node default')
        self.default, self.join, self.mountain_at = default, join, mountain_at
        self.source_reads = 0
        self.raw, self.prefix = PrefixMarks(), PrefixMarks()
        self.n = self.work = 0
        self.head = default
        self.bags = self.mountains = 0

    def _prior(self, end, width):
        if end == width:
            return self.default
        if end & (end-1):
            return self.prefix[end,width]
        # No merge occurred at (end-1), so this prefix of the old peak list
        # is the bag first created when its last width-sized mountain appeared.
        half = width//2
        return self.prefix[end-half,half]

    def _mountain_word(self, start, width):
        if self.mountain_at is not None and width > 1:
            require(start+width <= self.n, 'source word uses an unreceived row')
            self.source_reads += 1
            return self.mountain_at(start,width)
        return self.raw[start,width]

    def _bag(self, target, width):
        if not target & (target-1):
            require(width == 1 and target == self.n+1, 'wrong dependency at a no-merge issuance')
            return self.join(self.head, self.raw[target-2,1])
        if width == (target & -target):
            return self.join(self._prior(target-width,2*width), self._mountain_word(target-3*width,2*width))
        return self.join(self.prefix[target,2*width], self._mountain_word(target-2*width,width))

    def append(self, leaf):
        require(type(leaf) is bytes and len(leaf) == 32 and self.n+1 < 1 << 64, 'invalid native leaf')
        self.raw[self.n,1] = leaf
        self.n += 1
        low = self.n & -self.n
        new_bags = 2*low-1
        if low != 1 and not (self.n+low) & (self.n+low-1):
            new_bags ^= low
        new_mountains = low-1 if self.mountain_at is None else 0
        require(not (self.bags & new_bags or self.mountains & new_mountains), 'missed a service window')
        self.bags |= new_bags
        self.mountains |= new_mountains
        for _ in range(3 if self.mountain_at is None else 2):
            ready = self.bags | self.mountains
            if not ready:
                break
            smallest = ready & -ready
            target = (self.n//smallest+1)*smallest
            same_deadline = ready & (2*(target & -target)-1)
            width = 1 << (same_deadline.bit_length()-1)
            if self.mountains & width:
                start = target-3*width
                self.raw[start,2*width] = self.join(self.raw[start,width], self.raw[start+width,width])
                self.mountains ^= width
            else:
                self.prefix[target,width] = self._bag(target,width)
                self.bags ^= width
            self.work += 1
        target = self.n+1
        require(not (self.bags | self.mountains) & (2*(target & -target)-1), 'missed the ordinary native root')
        self.head = self.prefix[target,1]
        return self.head
