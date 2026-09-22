"""Coalesce equal range-root values before assigning outer creation addresses.

The public activation rows below cost O(log^3 N) words in the direct full
capacity construction. No constant-sized or free setup is assumed.
"""
from address import Program, Oracle
from geometry import (Template, first_activation, first_changed, first_score,
                      minimum_suffix, range_at, stage_index, topology)
from compiler import coordinate


class Values:
    def __init__(self, height, kind, capacity):
        self.template = Template(height,kind)
        self.rows = {}
        for stage in self.template.stages:
            if stage.root >= 0:
                continue
            row = self.rows.setdefault(stage.root,[None]*capacity)
            for required in range(capacity):
                when = first_activation(stage.state,0,required+1)
                if when is not None and (row[required] is None or when < row[required]):
                    row[required] = when

    def root(self, state):
        return self.template.stages[stage_index(state)].root

    def first(self, state, required):
        required = max(0,required)
        root = self.root(state)
        if root < 0:
            when = self.rows[root][required]
            return state.start+when if when is not None else None
        height,index = coordinate(root)
        start = state.start+(index << height)
        if height == 0:
            return start+1 if required == 0 else None
        end = start+(1 << height)
        if height == 1:
            return end if required == 0 else None
        exponent = height-2
        lower = 1 << exponent
        global_index = start >> height
        assert global_index & 1 == 0
        upper = (3 if global_index % 4 == 0 else 2) << exponent
        first = first_score(required)
        if first < lower:
            suffix = minimum_suffix(exponent,0,1,required)
            assert suffix is not None
            first = lower+suffix
        return end-1+first if first < upper else None


class CanonicalProgram(Program):
    def __init__(self, kind, capacity=128):
        super().__init__(kind,capacity)
        self.values = {}

    def table(self, state):
        if state.height not in self.values:
            self.values[state.height] = Values(state.height,self.kind,self.capacity)
        return self.values[state.height]

    def locate(self, n, pc):
        assert self.base.code[pc] is not None
        descriptor = self.descriptors[pc]
        state = range_at(n,descriptor.last)
        table = self.table(state)
        born = table.first(state,descriptor.activation-descriptor.last-1)
        assert born is not None and born <= n, (n,pc,state,descriptor,born)
        begin = first_changed(born)
        relative = descriptor.activation-1-begin
        assert 0 <= relative < 3, (n,pc,born,begin,descriptor)
        return born*(3*self.stride)+relative*self.stride+descriptor.ordinal


class CanonicalOracle(Oracle):
    def __init__(self, kind, capacity=128):
        super().__init__(kind,capacity)
        self.program = CanonicalProgram(kind,capacity)

    def inner(self, state):
        table = self.program.table(state)
        self.templates[state.height] = table.template
        root = table.root(state)
        if root >= 0:
            height,index = coordinate(root)
            return 'physical',height,index+(state.start >> height)
        return 'inner',state.start,state.height,root

    def tree(self, operand):
        if operand[0] == 'physical':
            _,height,index = operand
            return topology.perfect(index << height,height,topology.Profile(2,0))
        return super().tree(operand)
