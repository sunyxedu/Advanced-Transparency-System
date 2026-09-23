"""Exact delayed-forest geometry; not a scheduled builder or security protocol."""

from dataclasses import dataclass


@dataclass(frozen=True, order=True, slots=True)
class Interval:
    start: int
    height: int

    def __post_init__(self):
        if self.start < 0 or self.height < 0 or self.start % self.size:
            raise ValueError("interval must be nonnegative, dyadic and aligned")

    @property
    def size(self):
        return 1 << self.height

    @property
    def end(self):
        return self.start + self.size

    def children(self):
        if self.height == 0:
            raise ValueError("a singleton has no children")
        return (Interval(self.start, self.height - 1),
                Interval(self.start + self.size // 2, self.height - 1))

    def parent(self):
        return Interval(self.start // (2 * self.size) * (2 * self.size), self.height + 1)

    def ready_at(self, base_height):
        if base_height < 0:
            raise ValueError("negative base height")
        return self.end + (self.size >> base_height if self.height > base_height else 0)


def canonical_range(left, right):
    if left < 0 or right < left:
        raise ValueError("invalid half-open range")
    result = []
    while left < right:
        height = (right - left).bit_length() - 1
        if left:
            height = min(height, (left & -left).bit_length() - 1)
        block = Interval(left, height)
        result.append(block)
        left = block.end
    return tuple(result)


def ready_range(left, right, count, base_height):
    if count < right or base_height < 0:
        raise ValueError("range is not completed or base height is negative")
    result = []
    stack = list(reversed(canonical_range(left, right)))
    while stack:
        block = stack.pop()
        if block.ready_at(base_height) <= count:
            result.append(block)
        else:
            a, b = block.children()
            stack.extend((b, a))
    return tuple(result)


def ready_cover(count, base_height):
    return ready_range(0, count, count, base_height)


def pending_prefix(count, base_height):
    if count < 0 or base_height < 0:
        raise ValueError("negative count or base height")
    result = []
    for height in range(base_height + 1, count.bit_length()):
        size = 1 << height
        block = Interval(count // size * size - size, height)
        if block.ready_at(base_height) > count:
            result.append(block)
    return tuple(result)


@dataclass(frozen=True, slots=True)
class ExtensionPlan:
    old: tuple[Interval, ...]
    suffix: tuple[Interval, ...]
    merges: tuple[Interval, ...]
    new: tuple[Interval, ...]


def extension_plan(old_count, new_count, base_height):
    if not 0 <= old_count <= new_count or base_height < 0:
        raise ValueError("invalid extension")
    old = ready_cover(old_count, base_height)
    suffix = ready_range(old_count, new_count, new_count, base_height)
    stack, merges = [], []
    for block in (*old, *suffix):
        stack.append(block)
        while len(stack) >= 2:
            left, right = stack[-2:]
            if left.height != right.height or left.end != right.start:
                break
            parent = left.parent()
            if parent.start != left.start or parent.ready_at(base_height) > new_count:
                break
            stack[-2:] = [parent]
            merges.append(parent)
    return ExtensionPlan(old, suffix, tuple(merges), tuple(stack))


@dataclass(frozen=True, slots=True)
class BuildWindow:
    start: int  # First serviced tick is start + 1.
    deadline: int
    quota: int  # Units per tick when total interval work equals its size.

    @property
    def ticks(self):
        return self.deadline - self.start

    @property
    def cleanup_deadline(self):
        return self.deadline + self.ticks


def build_window(block, base_height):
    if base_height < 0:
        raise ValueError("negative base height")
    if block.height <= base_height:
        return None
    return BuildWindow(block.end + (block.size >> (base_height + 1)),
                       block.ready_at(base_height), 2 << base_height)
