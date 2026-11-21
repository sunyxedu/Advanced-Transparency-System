"""Bounds for the live row/edge vectors of a streaming balanced-directory verifier."""

from dataclasses import dataclass


def ceil_div(x, y):
    return (x+y-1)//y


@dataclass(frozen=True)
class Physical:
    fanout: int
    pending: int
    leaf_capacity: int
    height: int
    incoming: int

    def __post_init__(self):
        if (any(type(x) is not int for x in (self.fanout,self.pending,self.leaf_capacity,self.height,self.incoming))
                or self.fanout < 2 or self.leaf_capacity < 1 or min(self.pending,self.height,self.incoming)<0):
            raise ValueError("invalid physical tree parameters")

    def at_level(self, rank):
        if type(rank) is not int or not 0 <= rank <= self.height:
            raise ValueError("rank outside physical tree")
        return self.incoming+(self.height-rank)*self.pending

    @property
    def replacements(self):
        # Even an old full base and unfinished tail contribute fewer than 2Q elements.
        return ceil_div(2*self.leaf_capacity-1+self.at_level(0),self.leaf_capacity)

    @property
    def child_edges(self):
        return self.fanout*self.replacements

    def stack_slots(self, history_height):
        """A conservative count of intermediate slots, each holding O(1) wide words."""
        if type(history_height) is not int or history_height < 0:
            raise ValueError("invalid history height")
        per_rank = (self.child_edges+self.fanout+3*(self.at_level(0)+self.pending+self.leaf_capacity)
                    +history_height+1)
        return (self.height+1)*per_rank


def merged_roots(child_counts, fanout):
    if not 1 <= len(child_counts) <= fanout or any(type(x) is not int or x < 1 for x in child_counts):
        raise ValueError("invalid child replacement counts")
    return ceil_div(sum(child_counts),fanout)
