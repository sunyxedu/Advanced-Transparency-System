"""Pin the current weighted frontier's starts until its final job completes.

This is a storage policy, not a certificate verifier. The caller must finish
the actual job before calling finish; old cover/proof metadata is separate.
"""

from dataclasses import dataclass

from .counted_history import require


@dataclass(frozen=True)
class Frame:
    start: object
    end: object
    first: int
    last: int
    mass: int
    name: str


class SnapshotFrontier:
    def __init__(self, arena, name='proof-frontier'):
        self.arena, self.name = arena, name
        self.frames, self.held, self.pending = [], None, None
        self.publications = self.mass = self.serial = 0

    def begin(self, checkpoint):
        require(self.held is None and self.pending is None, 'frontier job already pending')
        require(checkpoint.handle in self.arena.objects, 'frontier start unavailable')
        before = self.arena.potential()
        self.arena.root(self.name + '/incoming', checkpoint.handle)
        self.held = checkpoint
        self.arena.collect(self.arena.potential() - before)

    def plan(self, checkpoint, weight):
        require(self.held is not None and self.pending is None, 'frontier plan state')
        require(type(weight) is int and weight >= checkpoint.cut - self.held.cut >= 0,
                'frontier input mass')
        if not weight:
            require(checkpoint == self.held, 'nonidentity empty publication')
            self.pending = (0, None)
            return None
        start, first, mass, consumed = self.held, self.publications, weight, 0
        for child in reversed(self.frames):
            if child.mass.bit_length() > mass.bit_length():
                break
            start, first, mass = child.start, child.first, mass + child.mass
            consumed += 1
        self.serial += 1
        frame = Frame(start, checkpoint, first, self.publications + 1, mass,
                      self.name + '/node-' + str(self.serial))
        self.pending = (consumed, frame)
        return frame

    def finish(self, weight):
        """Storage phase only; run after the external proving job is ready."""
        require(self.pending is not None, 'no frontier job')
        consumed, frame = self.pending
        old_mass = sum(x.mass for x in self.frames)
        require(type(weight) is int and weight >= 0 and
                (frame is None and weight == 0 or frame is not None and
                 frame.mass == weight + sum(x.mass for x in self.frames[len(self.frames)-consumed:])),
                'frontier completion mass')
        before = self.arena.potential()
        if frame is not None:
            self.arena.root(frame.name, frame.start.handle)
            for child in self.frames[len(self.frames)-consumed:]:
                self.arena.root(child.name, None)
            self.frames = self.frames[:len(self.frames)-consumed] + [frame]
        self.arena.root(self.name + '/incoming', None)
        self.held = self.pending = None
        self.publications += 1
        self.mass = old_mass + weight
        self.arena.collect(self.arena.potential() - before)


def capped_buffer(circuit, prefix_mass):
    require(type(circuit) is int and type(prefix_mass) is int
            and circuit >= 1 and prefix_mass >= 1, 'buffer parameters')
    return 1 << (min(circuit, prefix_mass).bit_length() - 1)
