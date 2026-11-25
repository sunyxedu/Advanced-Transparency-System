"""Linear-word untrusted historical locator for authenticated backward radix rows."""

from backward_radix_nav_posts import Posting
from backward_radix_rows import digit, digit_layout


class Geometry:
    def __init__(self, profile, exponent, width, absolute=False):
        if not (type(width) is int and 2 <= width <= 64 and
                type(exponent) is int and 1 <= exponent <= 64):
            raise ValueError("invalid address width or jump exponent")
        self.width = width
        self.profile = profile
        self.exponent = exponent
        self.absolute = absolute
        self.edges = []
        native = {z: min(width, z + b) for z, b in digit_layout((1 << width) - 1, profile)}
        jump = 1 << max(1, ((width - 1).bit_length() + exponent - 1) // exponent)
        for z in range(width):
            if absolute:
                self.edges.append((width,) if z in native else ())
                continue
            ends = set()
            length = 1
            while z % length == 0 and z + length <= width:
                ends.add(z + length)
                length *= jump
            if z in native:
                ends.add(native[z])
            self.edges.append(tuple(sorted(ends)))

        # For routing use aligned jumps only. Additional native digit edges
        # give direct downward ranks without altering the jump-count proof.
        self.step = []
        for z in range(width):
            length = 1
            while z % (length * jump) == 0 and z + length * jump <= width:
                length *= jump
            self.step.append(z + length)

    def cap(self, z):
        return min(self.width, 1 << (z // 2))


class Queries:
    def _slot_at(self, seq, maximum):
        if not 1 <= seq <= self.count:
            raise ValueError("unknown original state row")
        prefix = 0
        if self.geometry.absolute:
            for z, bits in reversed(digit_layout(self.slots, self.geometry.profile)):
                if z >= self.height:
                    continue
                base = prefix << bits
                valid = min(1 << bits, ((self.slots - 1) >> z) + 1 - base)
                for child in range(valid - 1, -1, -1):
                    post = self._posting(z, self.geometry.width, base + child)
                    after = post.rank(seq)
                    if after and (maximum or after != post.rank(seq - 1)):
                        prefix = base + child
                        break
                else:
                    raise ValueError("missing absolute source position")
            return prefix
        at = seq
        for z in range(self.height - 1,-1,-1):
            left = self._posting(z,z+1,2*prefix)
            ones_left = left.rank(at)
            right = at > ones_left if maximum else ones_left == left.rank(at-1)
            at = at-ones_left if right else ones_left
            prefix = 2*prefix + int(right)
        return prefix

    def slot_at(self, seq):
        return self._slot_at(seq,False)

    def slots_at(self, seq):
        return 0 if seq == 0 else self._slot_at(seq,True) + 1

    def _lift(self, z, group, rank):
        while rank and z < self.height:
            upper = self.geometry.step[z]
            rank = self._posting(z, upper, group).select(rank)
            group >>= upper - z
            z = upper
        return rank

    def lookup(self, row):
        if not (1 <= row.seq <= self.count and 0 <= row.slot < row.slots <= self.slots):
            raise ValueError("row outside the available historical locator")
        ranks = row.seq - 1
        layout = digit_layout(row.slots, self.geometry.profile)
        result = [None] * len(layout)
        for level in range(len(layout) - 1, -1, -1):
            z, bits = layout[level]
            upper = min(self.geometry.width, z + bits)
            own = digit(row.slot, z, bits)
            base = (row.slot >> (z + bits)) << bits
            values = [0] * (1 << bits)
            own_rank = 0
            valid = min(len(values), ((row.slots - 1) >> z) + 1 - base)
            for child in range(valid):
                group = base + child
                if self.geometry.absolute and z < self.height:
                    post = self._posting(z, self.geometry.width, group)
                    if child != own:
                        local = post.rank(row.seq - 1)
                        if local:
                            values[child] = post.select(local)
                    continue
                if z >= self.height:
                    local = ranks if group == 0 else 0
                else:
                    local = self._posting(z, upper, group).rank(ranks)
                if child == own:
                    own_rank = local
                elif local:
                    values[child] = self._lift(z, group, local)
            result[level] = values
            ranks = own_rank
        return result


class Navigation(Queries):
    def __init__(self, profile=1, jump_exponent=4, word_bits=64, *, absolute=False):
        self.geometry = Geometry(profile, jump_exponent, word_bits, absolute)
        self.count = 0
        self.slots = 0
        self.height = 0
        self.counts = []
        self.lists = {}

    @classmethod
    def resume(cls, path, *, indexed=True, access="mmap"):
        """Recover the mutable helper by replaying slots from one frozen file."""
        from backward_radix_nav_wire import FrozenNavigation
        with FrozenNavigation.open(path,indexed=indexed,access=access) as frozen:
            geometry = getattr(frozen,"geometry",None)
            if geometry is None:
                result = cls(frozen.profile,frozen.exponent,frozen.width)
            else:
                result = cls(geometry.profile,geometry.exponent,geometry.width,absolute=geometry.absolute)
            for i in range(1,frozen.count+1):
                result.append(frozen.slot_at(i))
        return result

    def _posting(self, z, upper, group):
        return self.lists[z, upper][group]

    def append(self, slot):
        next_count = self.count + 1
        if (type(slot) is not int or not 0 <= slot <= self.slots or
                next_count >= 1 << self.geometry.width):
            raise ValueError("invalid new slot or address-space exhaustion")
        next_slots = max(self.slots, slot + 1)
        height = (next_slots - 1).bit_length()
        for z in range(self.height, height):
            self.counts.append([self.count])
            for upper in self.geometry.edges[z]:
                self.lists[z, upper] = [Posting(self.geometry.cap(z), self.geometry.width, self.count)]
        self.height = height
        # All ancestors used below must still represent the preceding prefix.
        for z in range(height):
            group = slot >> z
            for upper in self.geometry.edges[z]:
                postings = self.lists[z, upper]
                if group == len(postings):
                    postings.append(Posting(self.geometry.cap(z), self.geometry.width))
                parent = slot >> upper
                if upper >= height:
                    position = next_count
                else:
                    counts = self.counts[upper]
                    position = counts[parent] + 1 if parent < len(counts) else 1
                postings[group].append(position)
        for z in range(height):
            group = slot >> z
            counts = self.counts[z]
            if group == len(counts):
                counts.append(0)
            counts[group] += 1
        self.slots, self.count = next_slots, next_count

    def write(self, path, *, format="auto"):
        from backward_radix_nav_wire import write
        return write(self, path, format=format)


def __getattr__(name):
    if name == "FrozenNavigation":
        from backward_radix_nav_wire import FrozenNavigation
        return FrozenNavigation
    raise AttributeError(name)
