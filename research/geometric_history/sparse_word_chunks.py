"""Independent word-machine bursts with a shared old/new sparse-memory opening."""

from dataclasses import dataclass
from hashlib import sha256

from .counted_history import require


def branch(a, b):
    return sha256(b'RAMJOIN1'+a+b).digest()


def radix_order(keys, bits):
    """Integer order without comparison-sorting a dense batch of machine addresses."""
    values = list(keys)
    if len(values) < 2:
        return tuple(values)
    digit = len(values).bit_length()-1
    mask = (1 << digit)-1
    for shift in range(0, bits, digit):
        buckets = [[] for _ in range(mask+1)]
        for value in values:
            buckets[(value >> shift) & mask].append(value)
        values = [v for bucket in buckets for v in bucket]
    return tuple(values)


class Layout:
    def __init__(self, program):
        self.program = program
        self.height = (program.cells-1).bit_length()
        self.word_bytes = (program.width+7)//8
        default = [self.leaf(0)]
        for _ in range(self.height):
            default.append(branch(default[-1], default[-1]))
        self.default = tuple(default)

    def leaf(self, value):
        require(type(value) is int and 0 <= value <= self.program.mask, 'invalid memory word')
        return sha256(b'RAMWORD1'+value.to_bytes(self.word_bytes, 'big')).digest()


@dataclass(frozen=True)
class State:
    ticks: int
    pc: int
    a: int
    b: int
    root: bytes


@dataclass(frozen=True)
class Opening:
    addresses: tuple
    old_values: tuple
    siblings: tuple
    slots: tuple


@dataclass(frozen=True)
class WorkLimit:
    maximum: int
    instruction: int = 1
    cell: int = 2
    fork: int = 2

    def __post_init__(self):
        values = self.maximum, self.instruction, self.cell, self.fork
        require(all(type(v) is int and v > 0 for v in values), 'invalid memory work budget')

    def price(self, steps, cells, forks):
        return steps*self.instruction + cells*self.cell + forks*self.fork

    def price_opening(self, proof):
        cells = len(proof.addresses)
        forks = cells+len(proof.siblings)-1
        return self.price(len(proof.slots), cells, forks)


class BurstPlanner:
    """Keep the prefix closure of the selected memory addresses in this burst."""
    def __init__(self, height, limit):
        self.base = 1 << height
        self.limit = limit
        self.seen = set()
        self.work = 0

    def admit(self, address):
        node = self.base+address
        missing = []
        while node and node not in self.seen:
            missing.append(node)
            node >>= 1
        cost = self.limit.instruction
        if missing:
            cost += self.limit.cell + (len(missing)-1)*self.limit.fork
        if self.work+cost > self.limit.maximum:
            return False
        self.seen.update(missing)
        self.work += cost
        return True


def traverse(layout, addresses, outside, leaf, join):
    """Visit both sides of every selected fork in shared, canonical order."""
    cursor = 0
    def visit(height, index):
        nonlocal cursor
        if cursor == len(addresses) or addresses[cursor] >= (index+1) << height:
            return outside(height, index)
        if height == 0:
            require(addresses[cursor] == index, 'out-of-order selected memory cell')
            cursor += 1
            return leaf(index)
        left = visit(height-1, 2*index)
        right = visit(height-1, 2*index+1)
        return join(height, index, left, right)
    root = visit(layout.height, 0)
    require(cursor == len(addresses), 'unvisited memory cell')
    return root


def verify(layout, old, proof, budget, *, work_limit=None):
    program = layout.program
    require(type(old) is State and type(old.root) is bytes and len(old.root) == 32
            and type(old.ticks) is int and old.ticks >= 0 and type(old.pc) is int and 0 <= old.pc < len(program.program)
            and all(type(x) is int and 0 <= x <= program.mask for x in (old.a,old.b)), 'invalid old CPU state')
    require(type(proof) is Opening and all(type(x) is tuple for x in (proof.slots, proof.old_values,
            proof.addresses, proof.siblings)) and type(budget) is int and 0 < len(proof.slots) <= budget,
            'invalid microprogram extent')
    addresses = proof.addresses
    require(0 < len(addresses) == len(proof.old_values) <= len(proof.slots)
            and all(type(a) is int and 0 <= a < program.cells for a in addresses)
            and all(a < b for a,b in zip(addresses, addresses[1:])), 'invalid memory cut')
    if work_limit is not None:
        require(work_limit.price_opening(proof) <= work_limit.maximum, 'memory burst exceeds its verified work budget')
    values = list(proof.old_values)
    require(all(type(v) is int and 0 <= v <= program.mask for v in values), 'invalid old memory value')
    touched = bytearray(len(values))
    pc, a, b = old.pc, old.a, old.b
    for slot in proof.slots:
        op, arg, addr = program.request(pc, b)
        require(op != 'HALT' and type(slot) is int and 0 <= slot < len(values) and addresses[slot] == addr,
                'wrong memory address or execution after halt')
        touched[slot] = 1
        if op == 'STORE':
            values[slot] = a
        pc, a, b = program.registers(pc, a, b, op, arg, values[slot])
    require(all(touched), 'unused memory opening')
    old_words, new_words = iter(proof.old_values), iter(values)
    siblings = iter(proof.siblings)
    def outside(_height, _index):
        value = next(siblings, None)
        require(type(value) is bytes and len(value) == 32, 'missing memory sibling')
        return value, value
    prior, updated = traverse(layout, addresses, outside, lambda _: (layout.leaf(next(old_words)), layout.leaf(next(new_words))),
                              lambda _h, _i, l, r: (branch(l[0],r[0]), branch(l[1],r[1])))
    end = object()
    require(next(siblings, end) is end and prior == old.root, 'incorrect memory root or surplus sibling')
    return State(old.ticks+len(proof.slots), pc, a, b, updated)


class Memory:
    def __init__(self, layout, inputs):
        self.layout = layout
        program = layout.program
        require(len(inputs) == program.inputs and all(type(v) is int and 0 <= v <= program.mask for v in inputs),
                'invalid initialization')
        self.words = {i: value for i, value in enumerate(inputs) if value}
        self.nodes = {}
        current = {i: layout.leaf(value) for i, value in self.words.items()}
        for height in range(layout.height+1):
            self.nodes.update({(height,i): value for i,value in current.items()})
            if height < layout.height:
                parents = {i//2 for i in current}
                empty = layout.default[height]
                current = {p: branch(current.get(2*p,empty), current.get(2*p+1,empty)) for p in parents}
        self.state = State(0, 0, 0, 0, self.nodes.get((layout.height,0), layout.default[-1]))

    def advance(self, budget, *, work_limit=None):
        require(type(budget) is int and budget > 0, 'invalid instruction budget')
        layout, old = self.layout, self.state
        program = layout.program
        pc, a, b = old.pc, old.a, old.b
        initial, current, ordered = {}, {}, []
        planner = BurstPlanner(layout.height, work_limit) if work_limit is not None else None
        for _ in range(budget):
            if program.program[pc][0] == 'HALT':
                break
            op, arg, address = program.request(pc, b)
            if planner is not None and not planner.admit(address):
                require(ordered, 'one machine instruction exceeds the verified work budget')
                break
            if address not in initial:
                initial[address] = self.words.get(address, 0)
                current[address] = initial[address]
            ordered.append(address)
            if op == 'STORE':
                current[address] = a
            pc, a, b = program.registers(pc, a, b, op, arg, current[address])
        require(ordered, 'empty burst at halt')
        addresses = radix_order(initial, layout.height)
        ranks = {addr:i for i,addr in enumerate(addresses)}
        siblings, staged = [], {}
        def outside(height, index):
            h = self.nodes.get((height,index), layout.default[height])
            siblings.append(h)
            return h
        def save(height, index, h):
            staged[height,index] = h
            return h
        root = traverse(layout, addresses, outside, lambda i: save(0, i, layout.leaf(current[i])),
                        lambda h, i, l, r: save(h, i, branch(l,r)))
        proof = Opening(addresses, tuple(initial[a] for a in addresses), tuple(siblings), tuple(ranks[a] for a in ordered))
        if planner is not None:
            require(work_limit.price_opening(proof) == planner.work, 'different generated and verified burst prices')
        for loc, h in staged.items():
            if h == layout.default[loc[0]]:
                self.nodes.pop(loc, None)
            else:
                self.nodes[loc] = h
        for addr, value in current.items():
            if value:
                self.words[addr] = value
            else:
                self.words.pop(addr, None)
        self.state = State(old.ticks+len(ordered), pc, a, b, root)
        return proof
