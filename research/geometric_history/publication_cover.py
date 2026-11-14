"""One final full witness per publication, with shared historical cover metadata.

There is no succinct certificate backend here. A caller receives the final
complete witness once; actual proof generation, storage and delays are extra.
"""

from dataclasses import dataclass

from .counted_history import require
from .shared_witness_archive import WitnessArchive


@dataclass(frozen=True)
class Interval:
    first: int
    last: int
    mass: int
    previous: int | None
    children: tuple
    incoming_mass: int

    @property
    def rank(self):
        return self.mass.bit_length() - 1


class PublicationCover:
    def __init__(self, genesis):
        self.archive = WitnessArchive(genesis)
        self.nodes, self.heads = [], [None]

    def append(self, transition):
        self.archive.ingest(transition)
        last = len(self.archive.boundaries) - 1
        weight = transition.new.net.cut - transition.old.net.cut
        weight += sum(len(raw) for raw in transition.records)
        current = self.heads[-1]
        if not weight:
            self.heads.append(current)
            return None
        first, mass, children = last - 1, weight, []
        while current is not None and self.nodes[current].rank <= mass.bit_length() - 1:
            child = self.nodes[current]
            first, mass = child.first, mass + child.mass
            children.append(current)
            current = child.previous
        node = Interval(first, last, mass, current, tuple(reversed(children)), weight)
        self.nodes.append(node)
        self.heads.append(len(self.nodes) - 1)
        # Reconstruct only this final interval. Transient binary merge nodes
        # were never published, and are neither generated nor stored.
        packet, _ = self.archive.interval(first, last)
        return packet

    def cover(self, publication):
        require(type(publication) is int and 0 <= publication < len(self.heads),
                'cover publication range')
        out, current = [], self.heads[publication]
        while current is not None:
            out.append(current)
            current = self.nodes[current].previous
        return tuple(reversed(out))

    def witness(self, node):
        require(type(node) is int and 0 <= node < len(self.nodes), 'cover node range')
        interval = self.nodes[node]
        return self.archive.interval(interval.first, interval.last)[0]
