"""A bounded word CPU wired into the initialized-memory sparse relation.

This materialized diagnostic compiles every instruction and memory binding.
It supplies neither a raw-log verifier program nor a succinct proof backend.
"""

from dataclasses import dataclass

from .counted_history import require
from .initialized_memory import InitializedMemory
from .phased_permutation import Constraint, ProductCircuit


@dataclass(frozen=True)
class Execution:
    inputs: tuple
    states: tuple  # (pc, a, b), including the initial and terminal states.
    accesses: tuple


class WordRAM:
    def __init__(self, field, width, cells, inputs, steps, program):
        require(type(width) is int and 1 <= width <= field.bits, 'word width')
        require(type(cells) is int and 1 <= cells <= 1 << width, 'word address capacity')
        require(type(inputs) is int and 0 <= inputs <= cells, 'input word count')
        require(type(steps) is int and steps >= 0, 'step bound')
        require(type(program) is tuple and 1 <= len(program) <= 1 << width, 'program size')
        constant = {'SET_A', 'SET_B'}
        shift, jump = {'ROR', 'SHR'}, {'JMP', 'JZ'}
        ordinary = {'SWAP', 'XOR', 'AND', 'ADD', 'LOAD', 'STORE', 'HALT'}
        for position, instruction in enumerate(program):
            require(type(instruction) is tuple and len(instruction) == 2
                    and type(instruction[0]) is str and type(instruction[1]) is int,
                    'instruction shape')
            op, arg = instruction
            require(op in constant | shift | jump | ordinary, 'opcode')
            bound = ((1 << width) if op in constant else width if op in shift
                     else len(program) if op in jump else 1)
            require(0 <= arg < bound, 'instruction argument')
            require((op == 'HALT') == (position == len(program) - 1), 'terminal HALT')
        self.field, self.width, self.cells = field, width, cells
        self.inputs, self.steps, self.program = inputs, steps, program
        self.mask, self.pc_width = (1 << width) - 1, max(1, (len(program) - 1).bit_length())
        self.memory = InitializedMemory(field, cells, inputs + steps)
        cursor = self.memory.early_size

        def allocate(count=1):
            nonlocal cursor
            out = tuple(range(cursor, cursor + count))
            cursor += count
            return out

        self.state_slots = tuple((allocate(self.pc_width), allocate(width), allocate(width))
                                 for _ in range(steps + 1))
        self.input_bits = tuple(allocate(width) for _ in range(inputs))
        self.memory_bits = tuple(allocate(width) for _ in range(steps))
        self.output, = allocate()
        constraints, self.auxiliary = list(self.memory.deterministic), []
        one = ((0, 1),)

        def wire(slot):
            return ((slot, 1),)

        def enforce(left, right, output=()):
            constraints.append(Constraint(left, right, output))
            return len(constraints) - 1

        def equal(left, right=()):
            enforce(left, one, right)

        def multiply(left, right):
            out, = allocate()
            enforce(left, right, wire(out))
            self.auxiliary.append((out, left, right))
            return wire(out)

        def pack(slots):
            return tuple((slot, 1 << bit) for bit, slot in enumerate(slots))

        def bits(slots):
            for slot in slots:
                enforce(wire(slot), wire(slot) + one)

        for state in self.state_slots:
            for word in state:
                bits(word)
        for word in self.input_bits + self.memory_bits:
            bits(word)
        for word in self.state_slots[0]:
            for slot in word:
                equal(wire(slot))
        for bit, slot in enumerate(self.state_slots[-1][0]):
            equal(wire(slot), one if (len(program) - 1) >> bit & 1 else ())
        for address, (word, source) in enumerate(zip(self.input_bits, self.memory.input_slots)):
            equal(wire(source[0]), ((0, address),))
            equal(wire(source[1]), one)
            equal(wire(source[2]), pack(word))
        self.selector_slots, self.store_binding_rows = [], []
        for step, ((pc, a, b), (next_pc, next_a, next_b), value_bits) in enumerate(
                zip(self.state_slots, self.state_slots[1:], self.memory_bits)):
            selectors = []
            for j in range(len(program)):
                selected = one
                for bit, slot in enumerate(pc):
                    literal = wire(slot) if j >> bit & 1 else wire(slot) + one
                    selected = multiply(selected, literal)
                selectors.append(selected)
            self.selector_slots.append(tuple(s[0][0] for s in selectors))
            equal(tuple(term for s in selectors for term in s), one)
            zero = one
            for slot in a:
                zero = multiply(zero, wire(slot) + one)
            carry, addition, conjunction = (), [], []
            for left, right in zip(a, b):
                pair = wire(left) + wire(right)
                addition.append(pair + carry)
                both = multiply(wire(left), wire(right))
                propagated = multiply(pair, carry)
                carry = both + propagated
                conjunction.append(multiply(wire(left), wire(right)))
            selected_a, selected_b = [[] for _ in a], [[] for _ in b]
            pc_terms = [[] for _ in pc]
            memory_select, store_select = [], []
            for j, ((op, arg), selected) in enumerate(zip(program, selectors)):
                candidate_a, candidate_b = list(map(wire, a)), list(map(wire, b))
                if op in ('SET_A', 'SET_B'):
                    constant_word = [one if arg >> bit & 1 else () for bit in range(width)]
                    if op == 'SET_A':
                        candidate_a = constant_word
                    else:
                        candidate_b = constant_word
                elif op == 'SWAP':
                    candidate_a, candidate_b = candidate_b, candidate_a
                elif op == 'XOR':
                    candidate_a = [wire(x) + wire(y) for x, y in zip(a, b)]
                elif op == 'AND':
                    candidate_a = conjunction
                elif op == 'ADD':
                    candidate_a = addition
                elif op == 'ROR':
                    candidate_a = [wire(a[(bit + arg) % width]) for bit in range(width)]
                elif op == 'SHR':
                    candidate_a = [wire(a[bit + arg]) if bit + arg < width else ()
                                   for bit in range(width)]
                elif op == 'LOAD':
                    candidate_a = list(map(wire, value_bits))
                for i, (left, right) in enumerate(zip(candidate_a, candidate_b)):
                    selected_a[i].extend(multiply(selected, left))
                    selected_b[i].extend(multiply(selected, right))
                if op in ('LOAD', 'STORE'):
                    memory_select.extend(selected)
                if op == 'STORE':
                    store_select.extend(selected)
                target = j if op == 'HALT' else arg if op == 'JMP' else j + 1
                branch = multiply(selected, zero) if op == 'JZ' else ()
                for bit in range(self.pc_width):
                    if target >> bit & 1:
                        pc_terms[bit].extend(selected)
                    if op == 'JZ' and (target ^ arg) >> bit & 1:
                        pc_terms[bit].extend(branch)
            for slot, terms in zip(next_a + next_b, selected_a + selected_b):
                equal(wire(slot), tuple(terms))
            for slot, terms in zip(next_pc, pc_terms):
                equal(wire(slot), tuple(terms))
            address, write, value = self.memory.input_slots[inputs + step]
            enforce(tuple(memory_select), pack(b), wire(address))
            equal(wire(write), tuple(store_select))
            self.store_binding_rows.append(enforce(tuple(store_select), wire(value) + pack(a)))
            equal(wire(value), pack(value_bits))
        equal(wire(self.output), pack(self.state_slots[-1][1]))
        self.auxiliary = tuple(self.auxiliary)
        self.selector_slots = tuple(self.selector_slots)
        self.store_binding_rows = tuple(self.store_binding_rows)
        self.early_size, self.deterministic = cursor, tuple(constraints)
        self.circuit = ProductCircuit(field, cursor, self.memory.obligations, self.deterministic)

    def execute(self, inputs):
        """Generate a native bounded trace; the constraints verify it later."""
        require(type(inputs) is tuple and len(inputs) == self.inputs
                and all(type(v) is int and 0 <= v <= self.mask for v in inputs), 'input words')
        memory = [0] * self.cells
        accesses = []
        for address, value in enumerate(inputs):
            memory[address] = value
            accesses.append((address, 1, (value,)))
        pc, a, b = 0, 0, 0
        states = [(pc, a, b)]
        for _ in range(self.steps):
            op, arg = self.program[pc]
            address = b if op in ('LOAD', 'STORE') else 0
            require(address < self.cells, 'execution memory address')
            write = int(op == 'STORE')
            value = a if write else memory[address]
            accesses.append((address, write, (value,)))
            if write:
                memory[address] = value
            next_pc = pc if op == 'HALT' else arg if op == 'JMP' or op == 'JZ' and a == 0 else pc + 1
            if op == 'SET_A':
                a = arg
            elif op == 'SET_B':
                b = arg
            elif op == 'SWAP':
                a, b = b, a
            elif op == 'XOR':
                a ^= b
            elif op == 'AND':
                a &= b
            elif op == 'ADD':
                a = (a + b) & self.mask
            elif op == 'ROR':
                a = ((a >> arg) | (a << (self.width - arg))) & self.mask
            elif op == 'SHR':
                a >>= arg
            elif op == 'LOAD':
                a = value
            pc = next_pc
            states.append((pc, a, b))
        return Execution(inputs, tuple(states), tuple(accesses))

    def advice(self, generator, execution):
        require(type(execution) is Execution and type(execution.inputs) is tuple
                and len(execution.inputs) == self.inputs
                and all(type(v) is int and 0 <= v <= self.mask for v in execution.inputs), 'execution inputs')
        require(type(execution.states) is tuple and len(execution.states) == self.steps + 1
                and all(type(state) is tuple and len(state) == 3
                        and all(type(v) is int for v in state)
                        and 0 <= state[0] < 1 << self.pc_width
                        and 0 <= state[1] <= self.mask and 0 <= state[2] <= self.mask
                        for state in execution.states), 'execution states')
        values = list(self.memory.advice(generator, execution.accesses))
        values.extend([0] * (self.early_size - len(values)))

        def set_bits(slots, value):
            for bit, slot in enumerate(slots):
                values[slot] = value >> bit & 1

        for slots, state in zip(self.state_slots, execution.states):
            for word, value in zip(slots, state):
                set_bits(word, value)
        for slots, value in zip(self.input_bits, execution.inputs):
            set_bits(slots, value)
        for slots, row in zip(self.memory_bits, execution.accesses[self.inputs:]):
            set_bits(slots, row[2][0])
        values[self.output] = execution.states[-1][1]

        def evaluate(form):
            out = 0
            for slot, coefficient in form:
                out ^= self.field.mul(values[slot], coefficient)
            return out

        for slot, left, right in self.auxiliary:
            values[slot] = self.field.mul(evaluate(left), evaluate(right))
        return tuple(values)

    def public_inputs(self, generator, output, input_pins=()):
        require(type(output) is int and 0 <= output <= self.mask, 'public word output')
        require(type(input_pins) is tuple and all(type(p) is tuple and len(p) == 2
                and type(p[0]) is int and 0 <= p[0] < self.inputs
                and type(p[1]) is int and 0 <= p[1] <= self.mask for p in input_pins), 'input pins')
        require([p[0] for p in input_pins] == sorted(set(p[0] for p in input_pins)), 'input pin positions')
        pins = tuple((self.memory.input_slots[i][2], value) for i, value in input_pins)
        return tuple(sorted(self.memory.public_inputs(generator) + pins + ((self.output, output),)))

    def witness(self, generator, execution, challenges, input_pins=()):
        return self.circuit.witness(self.advice(generator, execution), challenges,
                                    self.public_inputs(generator, execution.states[-1][1], input_pins))

    def accepts(self, generator, output, values, challenges, input_pins=()):
        return self.circuit.accepts(values, challenges, self.public_inputs(generator, output, input_pins))
