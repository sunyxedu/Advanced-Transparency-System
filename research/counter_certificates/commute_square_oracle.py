"""Exact native hash pricing for interchanging two authenticated tests on four immutable quadrant roots."""

from functools import cache


@cache
def internals(order,occupied):
    """Bit positions name (axis, complete nonempty set of a fork's quadrant leaves)."""
    parts=[]
    nodes=0
    for side in (0,1):
        mask=sum(1<<q for q in range(4) if q>>(1-order)&1==side)&occupied
        if mask:
            parts.append(mask)
        if mask.bit_count()==2:
            nodes|=1<<((1-order)*16+mask)
    if len(parts)==2:
        nodes|=1<<(order*16+occupied)
    return nodes


@cache
def tariff(occupied,updated):
    after=occupied|updated
    old=(internals(0,occupied),internals(1,occupied))
    new=(internals(0,after),internals(1,after))
    retain=sum(1<<(axis*16+mask) for axis in (0,1) for mask in range(1,16) if not mask&updated)
    retain&=new[0]|new[1]
    matrix=tuple((new[o]&~(old[p]&retain)).bit_count() for p in (0,1) for o in (0,1))
    least=min(matrix)
    # A preference means only one published order can attain the least service cost.
    permitted={i%2 for i,cost in enumerate(matrix) if cost==least}
    if not updated:
        kind="idle"
    elif len(permitted)==1:
        kind=next(iter(permitted))
    elif len(set(matrix))==1:
        kind="free"
    else:
        assert matrix==(least,least+1,least+1,least)
        kind="hold"
    return after,new,retain,matrix,least,kind


def all_cache_cost(occupied,requests,*,warm=True,initial=None):
    """Clairvoyant per-release minimum with all still-valid computed terms available in the warm model.

    An optimal purely speculative term can be deferred to its first use at equal or lower cost.
    An unspecified initial orientation is chosen for free.
    """
    if not 0<=occupied<16 or initial not in (None,0,1):
        raise ValueError("invalid starting square")
    states={internals(o,occupied):0 for o in ((0,1) if initial is None else (initial,))}
    for u in requests:
        if type(u) is not int or not 0<=u<16:
            raise ValueError("invalid changed-cell mask")
        occupied,choices,retain,_,_,_=tariff(occupied,u)
        final={}
        for nodes,value in states.items():
            clean=nodes&retain
            for needed in choices:
                cost=value+(needed&~clean).bit_count()
                stored=(clean|needed) if warm else needed
                if stored not in final or cost<final[stored]:
                    final[stored]=cost
        states=final
    return min(states.values())


def bounds(occupied,requests):
    """Actual deterministic service and expected randomized service in twice-integer units.

    A free starting order can be picked in hindsight. The online starting coin is independent of the trace.
    """
    # One match costs one unavoidable extra native fork. Bias is the most recent unmatched preference.
    bias=None
    last=0
    base=leaves=matching=online=twice_random=0
    for u in requests:
        occupied,_,_,matrix,unit,kind=tariff(occupied,u)
        base+=unit;leaves+=u.bit_count()
        if kind in (0,1):
            # If the previous occupancy was physically indifferent, the first directed birth has no entering toll.
            birth_free=matrix[kind]==unit and matrix[2+kind]==unit
            online+=matrix[2*last+kind]
            last=kind
            if birth_free:
                bias=kind
            elif bias is None:
                twice_random+=1;bias=kind
            elif bias!=kind:
                matching+=1;twice_random+=2;bias=None
        else:
            online+=matrix[3*last]
            if kind=="free":
                # Heavy data can materialize either order while doing its mandatory work.
                bias=None
            elif kind not in ("hold","idle"):
                raise ArithmeticError("unknown square update")
    return dict(base=base,changed_quadrants=leaves,matching=matching,deterministic_extra=online-base,
                twice_random_extra=twice_random)


class MatchingSelector:
    """One public orientation and at most one unmatched preference, against an oblivious trace."""

    def __init__(self,order):
        if order not in (0,1):
            raise ValueError("invalid issued starting orientation")
        self.order=order
        self.bias=None

    def choose(self,occupied,updated,coin):
        _,_,_,matrix,unit,kind=tariff(occupied,updated)
        if kind in (0,1):
            free_entry=matrix[kind]==matrix[2+kind]==unit
            if free_entry or self.bias is None or self.bias==kind:
                self.bias=self.order=kind
            else:
                self.bias=None
                self.order=coin()
        elif kind=="free":
            self.bias=None
            self.order=coin()
        if self.order not in (0,1):
            raise ValueError("orientation coin must return 0 or 1")
        return self.order


class ThresholdSelector:
    """A single fixed perturbation; draw uniformly from [-R,R] independently of the release trace."""

    def __init__(self,threshold):
        self.threshold=threshold
        self.difference=0
        self.order=int(self.difference<threshold)

    def observe(self,cost_a,cost_b):
        self.difference+=cost_b-cost_a
        self.order=int(self.difference<self.threshold)
        return self.order

    def choose(self,occupied,updated):
        _,_,_,matrix,_,_=tariff(occupied,updated)
        return self.observe(matrix[0],matrix[3])
