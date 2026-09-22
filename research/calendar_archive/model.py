"""Binary full-history hash arrays with arithmetic children and checkpoints.

Persistent per-record state consists of digests and a rank bit vector. There
is no root-reference array, per-node size/child table or retained record data.
Python arithmetic/object memory are not presented as native measurements.
"""
from dataclasses import dataclass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'outer_lifecycle'))
from canonical import CanonicalProgram
from geometry import events, first_changed, range_at, range_mask, stage_index
from compiler import Template, coordinate, physical_id
from reference import sized, topology
from rank import RankBits


@dataclass(frozen=True)
class CompactStage:
    state: object
    calls: tuple
    root: int


class CompactTemplate(Template):
    def __init__(self, source):
        self.height, self.kind = source.height, source.kind
        self.meta = tuple(source.meta)
        self.stages = tuple(CompactStage(s.state,s.calls,s.root) for s in source.stages)
        self.max_calls = source.max_calls


def physical(height, index):
    return physical_id(height,index) << 1


def physical_coordinate(reference):
    assert reference > 0 and reference & 3 == 0
    return coordinate(reference >> 1)


class Archive:
    def __init__(self, kind, context=bytes([203])*32, limit=sized.CAPACITY):
        assert kind in topology.KINDS and len(context) == 32 and 1 <= limit <= sized.CAPACITY
        self.context, self.kind, self.limit = context, kind, limit
        self.program = CanonicalProgram(kind,128)
        self.height_limit = limit.bit_length()-1
        # Precompute immutable geometry before accepting records. Strip the
        # diagnostic's O(H^2) explicit input lists from each inner template.
        for height in range(self.height_limit+1):
            from canonical import Values
            values = Values(height,kind,128)
            values.template = CompactTemplate(values.template)
            self.program.values[height] = values
        self.inner_stride = max(v.template.max_calls for v in self.program.values.values()) or 1
        self.outer_stride = 3*self.program.stride
        self.physical = [[] for _ in range(self.height_limit+2)]
        self.inner = [[] for _ in range(self.height_limit+1)]
        self.outer = []
        self.rank = RankBits()
        self.rank.append(0,self.outer_stride)  # Virtual checkpoint zero.
        self.n = self.internal_hashes = self.max_append_hashes = 0
        self.physical_reuses = self.outer_reuses = 0
        self.current = sized.wrap(context,2,0,kind,sized.empty(context))

    def template(self, height):
        return self.program.values[height].template

    def inner_reference(self, height, anchor, slot):
        return (self.template(height).reference(anchor,slot,self.inner_stride) << 2) | 1

    def inner_location(self, reference):
        value = reference >> 2
        born, offset = divmod(value,2*self.inner_stride)
        event, ordinal = divmod(offset,self.inner_stride)
        state = dict(events(born))[event]
        template = self.template(state.height)
        call = template.stages[stage_index(state)].calls[ordinal]
        assert call.result < 0
        anchor = state.start >> (state.height+2)
        slot = -call.result-1
        assert self.inner_reference(state.height,anchor,slot) == reference
        return state.height,anchor,slot

    def translated(self, height, anchor, operand):
        start = anchor << (height+2)
        if operand >= 0:
            level,index = coordinate(operand)
            return physical(level,index+(start >> level))
        return self.inner_reference(height,anchor,-operand-1)

    def range_root(self, state):
        template = self.template(state.height)
        operand = template.stages[stage_index(state)].root
        return self.translated(state.height,state.start >> (state.height+2),operand)

    def outer_operand(self, n, pc):
        if self.program.base.code[pc] is None:
            return self.range_root(range_at(n,self.program.descriptors[pc].last))
        return (self.program.locate(n,pc) << 2) | 2

    def raw_root(self, n):
        assert 1 <= n <= self.n
        count = range_mask(n).bit_count()
        return self.outer_operand(n,self.program.base.steps[count][1])

    def summary(self, reference):
        kind = reference & 3
        if kind == 0:
            height,index = physical_coordinate(reference)
            return sized.Summary(1 << height,self.physical[height][index])
        if kind == 1:
            height,anchor,slot = self.inner_location(reference)
            template = self.template(height)
            digest = self.inner[height][template.pool_index(anchor,slot)]
            return sized.Summary(template.meta[slot].size,digest)
        assert kind == 2
        virtual = reference >> 2
        assert self.rank.get(virtual) == 1
        born,pc = self.program.decode(virtual)
        descriptor = self.program.descriptors[pc]
        left,right = range_at(born,descriptor.first),range_at(born,descriptor.last)
        end = right.start+(1 << (right.height+1))-(0 if right.repeated else 1 << right.last)
        return sized.Summary(end-left.start,self.outer[self.rank.rank(virtual)])

    def children(self, reference):
        kind = reference & 3
        if kind == 0:
            height,index = physical_coordinate(reference)
            return () if height == 0 else (physical(height-1,2*index),physical(height-1,2*index+1))
        if kind == 1:
            height,anchor,slot = self.inner_location(reference)
            descriptor = self.template(height).meta[slot]
            return tuple(self.translated(height,anchor,x) for x in (descriptor.left,descriptor.right))
        assert kind == 2
        born,pc = self.program.decode(reference >> 2)
        return tuple(self.outer_operand(born,x) for x in self.program.base.code[pc])

    def materialize_physical(self, height, index):
        assert height > 0 and index <= len(self.physical[height])
        if index < len(self.physical[height]):
            self.physical_reuses += 1
            return
        result = sized.join(tuple(self.summary(x) for x in self.children(physical(height,index))))
        self.physical[height].append(result.digest)
        self.internal_hashes += 1

    def append(self, record):
        assert self.n < self.limit
        before = self.internal_hashes
        self.n += 1
        n = self.n
        self.physical[0].append(sized.leaf(self.context,record).digest)
        x = n+1
        lowest = x & -x
        if x != lowest:
            height = lowest.bit_length()
            delay = (1 << (height-1))-1
            index = (n-delay)//(1 << height)-1
            self.materialize_physical(height,index)
        for _,state in events(n):
            template = self.template(state.height)
            anchor = state.start >> (state.height+2)
            for call in template.stages[stage_index(state)].calls:
                if call.result >= 0:
                    level,index = physical_coordinate(self.translated(state.height,anchor,call.result))
                    self.materialize_physical(level,index)
                else:
                    slot = -call.result-1
                    assert len(self.inner[state.height]) == template.pool_index(anchor,slot)
                    children = [self.translated(state.height,anchor,c) for c in (call.left,call.right)]
                    result = sized.join(tuple(self.summary(c) for c in children))
                    self.inner[state.height].append(result.digest)
                    self.internal_hashes += 1
        count,changed = range_mask(n).bit_count(),first_changed(n)
        assert 0 <= count-changed <= 3
        for pc in range(self.program.base.steps[changed][0],self.program.base.steps[count][0]):
            code = self.program.base.code[pc]
            if code is None:
                continue
            virtual = self.program.locate(n,pc)
            if virtual < n*self.outer_stride:
                assert self.rank.get(virtual)
                self.outer_reuses += 1
                continue
            assert virtual >= self.rank.length and virtual < (n+1)*self.outer_stride
            children = [self.outer_operand(n,c) for c in code]
            result = sized.join(tuple(self.summary(c) for c in children))
            self.rank.append(0,virtual-self.rank.length)
            self.rank.append(1,1)
            assert self.rank.ones == len(self.outer)+1
            self.outer.append(result.digest)
            self.internal_hashes += 1
        self.rank.append(0,(n+1)*self.outer_stride-self.rank.length)
        assert self.rank.length == (n+1)*self.outer_stride
        result = self.summary(self.raw_root(n))
        assert result.size == n
        self.current = sized.wrap(self.context,2,0,self.kind,result)
        work = self.internal_hashes-before
        self.max_append_hashes = max(self.max_append_hashes,work)
        assert work <= 1+2*self.inner_stride+self.outer_stride

    def checkpoint(self, n):
        assert 0 <= n <= self.n
        if n == self.n:
            return self.current
        raw = sized.empty(self.context) if n == 0 else self.summary(self.raw_root(n))
        return sized.wrap(self.context,2,0,self.kind,raw)

    def inclusion(self, n, index):
        assert 0 <= index < n <= self.n
        current,at,steps = self.raw_root(n),index,[]
        while self.summary(current).size > 1:
            children = self.children(current)
            left = self.summary(children[0])
            slot = int(at >= left.size)
            if slot:
                at -= left.size
            steps.append((slot,(self.summary(children[1-slot]),)))
            current = children[slot]
        assert at == 0
        return sized.Inclusion(tuple(reversed(steps)))

    def consistency(self, m, n):
        assert 0 <= m <= n <= self.n
        if m == 0 or m == n:
            return sized.Consistency()
        old,new,cut = [self.raw_root(m)],[self.raw_root(n)],[]
        while old:
            a,b = self.summary(old[-1]),self.summary(new[-1])
            if a == b:
                cut.append(a)
                old.pop()
                new.pop()
            else:
                stack = old if a.size >= b.size else new
                children = self.children(stack.pop())
                assert children
                stack.extend(reversed(children))
        prefix = len(cut)
        cut.extend(self.summary(x) for x in reversed(new))
        def closing(root, pieces):
            at,out = 0,[]
            def visit(current):
                nonlocal at
                if at < len(pieces) and self.summary(current) == pieces[at]:
                    at += 1
                    out.append(0)
                else:
                    children = self.children(current)
                    assert len(children) == 2
                    for child in children:
                        visit(child)
                    out.append(2)
            visit(root)
            assert at == len(pieces)
            return tuple(out)
        return sized.Consistency(tuple(cut),closing(self.raw_root(m),cut[:prefix]),closing(self.raw_root(n),cut))

    def payload_bytes(self):
        hashes = sum(map(len,self.physical))+sum(map(len,self.inner))+len(self.outer)
        return 48*hashes+self.rank.payload_bytes()

    def setup_counts(self):
        tables = self.program.values.values()
        return {'outer_program_instructions':len(self.program.base.code),
                'inner_descriptors':sum(len(v.template.meta) for v in tables),
                'inner_stages':sum(len(v.template.stages) for v in tables),
                'inner_calls':sum(len(s.calls) for v in tables for s in v.template.stages),
                'activation_entries':sum(len(row) for v in tables for row in v.rows.values())}
