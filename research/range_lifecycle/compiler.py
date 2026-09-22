"""Compile the binary range lifetime into reusable hash templates.

Only the interior of a single source range is addressed here. Outer bagging,
the complete native archive and timing are separate obligations.
"""
from dataclasses import dataclass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'implicit_archive'))
from archive import coordinate, physical_id
from lifecycle import RangeState, anchor_lifetime
from reference import topology, stream


def events(n):
    """At most one scheduled-source state and one unmerged-leaf state."""
    assert n >= 1
    x = n+1
    lowest = x & -x
    trailing = lowest.bit_length()-1
    result = []
    if x != lowest:
        repeated = (x & (lowest << 1)) == 0
        end = x-lowest if repeated else x+lowest
        height = (end & -end).bit_length()-2
        result.append((0, RangeState(end-(1 << (height+1)), height, trailing+1, repeated)))
    if n & 1:
        result.append((1, RangeState(x-lowest, trailing-1, 0, False)))
    assert all(state.first_time() == n for _,state in result)
    return tuple(result)


@dataclass(frozen=True)
class Call:
    left: int
    right: int
    result: int


@dataclass(frozen=True)
class Meta:
    left: int
    right: int
    start: int
    size: int
    stage: int
    ordinal: int


@dataclass(frozen=True)
class Stage:
    state: RangeState
    inputs: tuple
    calls: tuple
    root: int


def stage_index(state):
    return state.height+state.last if state.repeated else state.height-state.last


class Template:
    def __init__(self, height, kind):
        assert height >= 0 and kind in topology.KINDS
        # Buffered changes only the outer range bag; its inner bag is nested.
        self.height, self.kind = height, kind
        self.meta, self.stages = [], []
        known, available = {}, set()
        state_list = [RangeState(0,height,last,False) for last in range(height,-1,-1)]
        state_list += [RangeState(0,height,last,True) for last in range(1,height+1)]

        def interval(node):
            if node < 0:
                descriptor = self.meta[-node-1]
                return descriptor.start, descriptor.size
            level, index = coordinate(node)
            return index << level, 1 << level

        for state in state_list:
            stage = len(self.stages)
            assert stage == stage_index(state)
            inputs = tuple(physical_id(level,start >> level) for start,level in state.coordinates())
            available.update(inputs)
            calls = []

            def join(left, right):
                if left >= 0 and right >= 0:
                    a, i = coordinate(left)
                    b, j = coordinate(right)
                    if a == b and i & 1 == 0 and j == i+1:
                        result = physical_id(a+1,i >> 1)
                        if result not in available:
                            calls.append(Call(left,right,result))
                            available.add(result)
                        return result
                key = left,right
                if key in known:
                    return known[key]
                a, size = interval(left)
                b, other = interval(right)
                assert a+size == b
                result = -1-len(self.meta)
                self.meta.append(Meta(left,right,a,size+other,stage,len(calls)))
                known[key] = result
                calls.append(Call(left,right,result))
                return result

            if kind == 'flat' or kind == 'nested8' and len(inputs) <= 8:
                root = inputs[0]
                for node in inputs[1:]:
                    root = join(root,node)
            else:
                def replace(node):
                    if node.size == 1:
                        return inputs[node.start]
                    a,b = node.children()
                    return join(replace(a),replace(b))
                root = replace(topology.prior.meta_shape(len(inputs)))
            self.stages.append(Stage(state,inputs,tuple(calls),root))
        self.max_calls = max(map(lambda x:len(x.calls),self.stages))

    def tree(self, node, start=0):
        profile = topology.Profile(2,0)
        if node >= 0:
            height, index = coordinate(node)
            return topology.perfect(start+(index << height),height,profile)
        descriptor = self.meta[-node-1]
        return topology.join((self.tree(descriptor.left,start),self.tree(descriptor.right,start)))

    def materialization_time(self, anchor, slot):
        assert anchor >= 0
        descriptor = self.meta[slot]
        return (anchor << (self.height+2))+self.stages[descriptor.stage].state.first_time()

    def pool_index(self, anchor, slot):
        assert 0 <= slot < len(self.meta) and anchor >= 0
        return anchor*len(self.meta)+slot

    def reference(self, anchor, slot, stride):
        """Untyped event reference; the enclosing archive must reserve a tag."""
        descriptor = self.meta[slot]
        state = self.stages[descriptor.stage].state
        event = int(not state.repeated and state.last == 0)
        assert descriptor.ordinal < stride
        return self.materialization_time(anchor,slot)*(2*stride)+event*stride+descriptor.ordinal


def resolve(reference, stride, templates):
    n, offset = divmod(reference,2*stride)
    event, ordinal = divmod(offset,stride)
    states = dict(events(n))
    assert event in states
    state = states[event]
    template = templates[state.height]
    stage = template.stages[stage_index(state)]
    assert ordinal < len(stage.calls)
    node = stage.calls[ordinal].result
    assert node < 0
    anchor = state.start >> (state.height+2)
    slot = -node-1
    assert template.reference(anchor,slot,stride) == reference
    return state.height, anchor, slot
