"""Recover outer program nodes from creation time and a bounded event slot.

This is an address diagnostic, not a full hash archive. Its oracle records
children to test the arithmetic decoder; those records are not excluded from
any measured implementation's memory.
"""
from dataclasses import dataclass
from geometry import (Template, events, first_activation, first_changed, period,
                      range_at, range_mask, stage_index, topology, stream)


@dataclass(frozen=True)
class Descriptor:
    first: int
    last: int
    activation: int
    ordinal: int


class Program:
    def __init__(self, kind, capacity=128):
        self.kind, self.capacity = kind, capacity
        self.base = stream.Program(kind,capacity)
        self.stride = self.base.max_joins
        self.descriptors, self.joins = [], [()]
        for count in range(1,capacity+1):
            begin,end = self.base.steps[count-1][0],self.base.steps[count][0]
            instructions = []
            for pc in range(begin,end):
                code = self.base.code[pc]
                if code is None:
                    descriptor = Descriptor(count-1,count-1,count,-1)
                else:
                    left,right = code
                    a,b = self.descriptors[left],self.descriptors[right]
                    assert a.last+1 == b.first
                    descriptor = Descriptor(a.first,b.last,count,len(instructions))
                    instructions.append(pc)
                self.descriptors.append(descriptor)
            self.joins.append(tuple(instructions))

    def locate(self, n, pc):
        assert self.base.code[pc] is not None
        descriptor = self.descriptors[pc]
        state = range_at(n,descriptor.last)
        born = first_activation(state,descriptor.last,descriptor.activation)
        assert born is not None and born <= n, (n,pc,state,descriptor,born)
        begin = first_changed(born)
        relative = descriptor.activation-1-begin
        assert 0 <= relative < 3, (n,pc,born,begin,descriptor)
        slot = relative*self.stride+descriptor.ordinal
        return born*(3*self.stride)+slot

    def decode(self, reference):
        born, slot = divmod(reference,3*self.stride)
        count = first_changed(born)+slot//self.stride+1
        ordinal = slot % self.stride
        assert count <= range_mask(born).bit_count()
        assert ordinal < len(self.joins[count])
        pc = self.joins[count][ordinal]
        assert self.locate(born,pc) == reference
        return born,pc


class Oracle:
    """Store exact children independently to audit the arithmetic addresses."""
    def __init__(self, kind, capacity=128):
        self.program = Program(kind,capacity)
        self.templates = {}
        self.seen = {}
        self.current = None
        self.n = self.max_new = self.reused = 0

    def inner(self, state):
        key = state.height
        if key not in self.templates:
            self.templates[key] = Template(key,self.program.kind)
        template = self.templates[key]
        node = template.stages[stage_index(state)].root
        # Keep the canonical range-template handle; physical nodes normalize
        # across anchor replacements only in the geometry comparison below.
        return 'inner',state.start,state.height,node

    def operand(self, n, pc):
        if self.program.base.code[pc] is None:
            position = self.program.descriptors[pc].last
            return self.inner(range_at(n,position))
        return 'outer',self.program.locate(n,pc)

    def append(self):
        self.n += 1
        n, program = self.n,self.program
        count,changed = range_mask(n).bit_count(),first_changed(n)
        assert count <= program.capacity and 0 <= count-changed <= 3
        fresh = 0
        for pc in range(program.base.steps[changed][0],program.base.steps[count][0]):
            code = program.base.code[pc]
            if code is None:
                continue
            reference = program.locate(n,pc)
            born,_ = program.decode(reference)
            children = tuple(self.operand(n,c) for c in code)
            for child in children:
                if child[0] == 'outer':
                    assert child[1] in self.seen, ('missing child',n,pc,child)
            if reference in self.seen:
                assert self.seen[reference] == children, ('changed children',n,pc,reference,children,self.seen[reference])
                self.reused += 1
            else:
                assert born == n, ('missing old address',n,pc,reference,born)
                self.seen[reference] = children
                fresh += 1
        self.current = self.operand(n,program.base.steps[count][1])
        self.max_new = max(self.max_new,fresh)

    def tree(self, operand):
        if operand[0] == 'inner':
            _,start,height,node = operand
            return self.templates[height].tree(node,start)
        return topology.join(tuple(self.tree(x) for x in self.seen[operand[1]]))

    def decoded_children(self, reference):
        n,pc = self.program.decode(reference)
        return tuple(self.operand(n,child) for child in self.program.base.code[pc])
