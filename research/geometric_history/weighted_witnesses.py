"""Current complete-witness cover with ranks by actual generated row mass.

Children are not archived. This is neither a succinct-proof forest nor an
availability guarantee for every earlier checkpoint. Merges can be large.
"""

from dataclasses import dataclass

from .compose_batches import compose
from .counted_history import require
from .semantic_batches import verify_batch


@dataclass(frozen=True)
class Root:
    transition: object
    mass: int
    height: int = 0

    @property
    def rank(self):
        return self.mass.bit_length() - 1


class WitnessForest:
    def __init__(self, genesis):
        self.genesis = self.tip = genesis
        self.roots = []
        self.mass = self.forwards = self.merges = self.merge_mass = 0

    def push(self, transition):
        require(transition.old == self.tip, 'forest checkpoint discontinuity')
        _, checked = verify_batch(transition.old, transition.new,
                                  transition.records, transition.packet)
        weight = transition.new.net.cut - transition.old.net.cut
        if not weight:
            require(not transition.records, 'zero mass nonempty batch')
            return []
        current = Root(transition, weight)
        self.mass += weight
        self.forwards += checked['forwards']
        merged = []
        while self.roots and self.roots[-1].rank <= current.rank:
            left = self.roots.pop()
            joined, _ = compose(left.transition, current.transition)
            current = Root(joined, left.mass + current.mass,
                           1 + max(left.height, current.height))
            require(current.height <= current.rank, 'weighted height invariant')
            merged.append(current.mass)
            self.merges += 1
            self.merge_mass += current.mass
        self.roots.append(current)
        self.tip = transition.new
        require(sum(root.mass for root in self.roots) == self.mass, 'cover mass')
        require(all(a.rank > b.rank for a, b in zip(self.roots, self.roots[1:])), 'cover ranks')
        require(self.merge_mass <= self.mass * (self.mass.bit_length() - 1), 'merge mass budget')
        return merged
