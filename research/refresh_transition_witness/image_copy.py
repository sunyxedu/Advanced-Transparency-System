"""Root-only early image copying with a per-input authenticated write barrier.

Only this component's at-most-ten path operations are scheduled per input.
The raw-key mapper, refresh batch scheduler and serving-tree handoff are not
implemented here. Caller states are immutable and adopted only on success.
"""

from dataclasses import asdict, dataclass
import json

import image_paths as P
import transition as T


@dataclass(frozen=True)
class ImageState:
    scale: int
    deadline: int
    cursor: int
    profile: tuple
    ref: P.Ref


@dataclass(frozen=True)
class State:
    slots: P.SlotState
    next_scale: int = 4
    image: ImageState | None = None

    @staticmethod
    def genesis(context):
        return State(P.SlotState.genesis(context))


@dataclass(frozen=True)
class Activation:
    scale: int
    at: int
    profile: tuple
    ref: P.Ref
    allocation_boundary: int


@dataclass(frozen=True)
class Result:
    state: State
    activation: Activation | None
    paths: int
    levels: int
    max_path: int
    copies: int
    empty_copies: int
    barriers: int


def statement(state, activation):
    return json.loads(json.dumps(dict(state=asdict(state),
                                     activation=None if activation is None else asdict(activation))))


class Reader:
    """Bounded frames, one path at a time, with exact phase/position tags."""

    def __init__(self, stream, rows, height):
        T.require(type(rows) is int and rows >= 0 and T.integer(height, 0, 1024))
        self.limit = 1024 + 128 * (height + 1) * (64 + max(1, rows.bit_length()) + height)
        self.stream, self.frames, self.max_bytes = stream, 0, 0

    def take(self, tag):
        raw = self.stream.readline(self.limit + 1)
        T.require(raw and len(raw) <= self.limit and raw.endswith(b'\n'), 'missing or oversized image frame')
        try:
            frame = json.loads(raw)
        except (ValueError, UnicodeError, RecursionError) as error:
            raise ValueError('invalid image frame encoding') from error
        T.fields(frame, ('tag', 'data'))
        T.require(type(frame['tag']) is list and frame['tag'] == tag
                  and all(type(a) is type(b) for a, b in zip(frame['tag'], tag)),
                  'unexpected image frame tag')
        self.frames += 1
        self.max_bytes = max(self.max_bytes, len(raw))
        return frame['data']

    def finish(self):
        T.require(self.stream.read(1) == b'', 'extra image frame data')


def reader_height(state):
    # Allow one capacity doubling on the current own-slot increment.
    return max(state.slots.capacity.bit_length(),
               0 if state.image is None else state.image.profile[2])


def advance(context, state, own_slot, profile_for_scale, reader, claimed=None):
    row = state.slots.rows
    paths, levels, max_path = 0, 0, 0
    copies, empty_copies, barriers = 0, 0, 0

    def take(tag, capacity):
        nonlocal paths, levels, max_path
        paths += 1
        height = capacity.bit_length() - 1
        levels += height
        max_path = max(max_path, height)
        return reader.take(tag)

    capacity = state.slots.capacity * (2 if own_slot == state.slots.capacity else 1)
    proof = take(['slot-increment', row, own_slot], capacity)
    slots, old_value, new_value = P.increment(context, state.slots, own_slot, proof)
    del proof
    image, activation = state.image, None
    if image is not None:
        grammar, ref, cursor = P.Grammar('image', image.profile), image.ref, image.cursor
        capacity = 1 << image.profile[2]

        def write(slot, value, expected_old, phase):
            proof = take([phase, image.scale, row, slot], capacity)
            path = P.open_path(grammar, capacity, slot, ref, slots.rows, proof)
            T.require(path.value == expected_old, 'image old leaf disagrees with copy invariant')
            return path.rebuild(grammar, slot, value)

        def read(slot):
            proof = take(['slot-read', row, slot], slots.capacity)
            path = P.open_path(P.Grammar('slots', context), slots.capacity, slot,
                               slots.ref, slots.rows, proof)
            T.require(path.value is not None, 'allocated slot has no value')
            return path.value

        if own_slot < cursor:
            ref = write(own_slot, new_value, old_value, 'image-barrier')
            barriers = 1
        for _ in range(min(4, image.deadline - cursor)):
            if cursor < slots.slots:
                value = read(cursor)
                ref = write(cursor, value, None, 'image-copy')
            else:
                empty_copies += 1
            cursor += 1
            copies += 1
        image = ImageState(image.scale, image.deadline, cursor, image.profile, ref)
        if slots.rows == image.deadline:
            T.require(cursor == image.deadline and ref.count == slots.rows, 'incomplete image at deadline')
            activation = Activation(image.scale, slots.rows, image.profile, ref, image.deadline)
            image = None
    next_scale = state.next_scale
    if slots.rows == next_scale:
        T.require(image is None, 'overlapping image windows')
        profile = T.validate_profile(profile_for_scale(next_scale))
        T.require(profile[2] == (4 * next_scale - 1).bit_length(), 'wrong image policy height')
        grammar = P.Grammar('image', profile)
        image = ImageState(next_scale, 3 * next_scale // 2, 0, profile, grammar.empty(0, 1 << profile[2]))
        next_scale *= 2
    result_state = State(slots, next_scale, image)
    reader.finish()
    if claimed is not None:
        expected = statement(result_state, activation)
        # Plain Python equality identifies True with 1. These typed counters
        # and control fields must instead match their canonical JSON claim.
        T.require(type(claimed) is dict and json.dumps(claimed, sort_keys=True) ==
                  json.dumps(expected, sort_keys=True), 'wrong image step claim')
    T.require(paths <= 10)
    return Result(result_state, activation, paths, levels, max_path, copies, empty_copies, barriers)
