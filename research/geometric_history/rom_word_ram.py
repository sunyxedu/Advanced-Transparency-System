"""Class-decoded word CPU with the actual program ROM in the same relation.

This still materializes its full assignment and matrices. It is not a raw-log
verifier, a compact index/replay source or a complete succinct proof system.
"""

from .counted_history import require
from .initialized_memory import InitializedMemory
from .phased_permutation import Constraint, Obligation, ProductCircuit
from .program_rom import ProgramROM
from .word_program import Execution, WordProgram
from .word_ram import WordRAM


def opcode_profile(native):
    keys = tuple((op, arg if op in ('ROR', 'SHR') else 0) for op, arg in native.program)
    classes = tuple(sorted(set(keys)))
    identifiers = {key: i for i, key in enumerate(classes)}
    rows = tuple((identifiers[key], arg) for key, (_, arg) in zip(keys, native.program))
    return classes, rows


def layout_counts(native, steps):
    """Symbolic complete layout counts; this does not execute a large proof."""
    require(type(native) is WordProgram and type(steps) is int and steps >= 0, 'ROM count profile')
    classes, program = opcode_profile(native)
    w, s, i, p, k = native.width, native.cells, native.inputs, len(program), len(classes)
    a, n, m = i + steps, s + i + steps, p + steps
    q, r = max(1, a), n - 1
    length = q + 1 + 3 * r; bound = max(2 * q, length - 1)
    memory_early = 2 * bound + 6 * r + 3 * length + 3 + s + 3 * a + 5 * n
    memory_rows = 2 * bound + 10 * r + 7 * length + s + a + 17 * n + 5
    memory_nnz = 7 * bound + 35 * r + 25 * length + 3 * s + 3 * a + 60 * n + 11
    z = sum(value == 0 for address, row in enumerate(program) for value in (address,) + row)
    rom_early, rom_rows, rom_nnz = 2 + 7 * m, 3 * p + 14 * m, 9 * p + 53 * m - 4 - z
    auxiliary = 6 * w + 3 * k * w
    cpu_early = 3 * w * (steps + 1) + i * w + 2 * steps * w + steps * k + 1 + steps * auxiliary
    cpu_rows = (3 * w * (steps + 1) + i * w + 2 * steps * w + 4 * w + 3 * i + 1
                + steps * (auxiliary + 3 * w + 2 * k + 7))
    early, rows = memory_early + rom_early - 1 + cpu_early, memory_rows + rom_rows + cpu_rows
    late = 4 * length + 12 * n + 10 * m
    half = 1 << (max(early, 16 + late, (rows + 1) // 2) - 1).bit_length()
    nnz_upper = memory_nnz + rom_nnz + 90 * (steps + 1) * k * w + 12 * i * w + 2
    return dict(program_instructions=p, opcode_classes=k, native_cells=s, native_steps=steps,
                early_wires=early, constraints=rows, assignment_wires=2 * half,
                sparse_entries_upper=nnz_upper, cpu_auxiliary=steps * auxiliary,
                cpu_constraints=cpu_rows, late_auxiliary=late)


class ROMWordRAM(WordRAM):
    def __init__(self, field, width, cells, inputs, steps, program):
        require(type(width) is int and 1 <= width <= field.bits, 'word width')
        require(type(steps) is int and steps >= 0, 'step bound')
        self.native = WordProgram(width, cells, inputs, program)
        self.field, self.width, self.cells = field, width, cells
        self.inputs, self.steps, self.program = inputs, steps, program
        self.mask, self.pc_width = self.native.mask, width
        self.classes, self.program_rows = opcode_profile(self.native)
        self.memory = InitializedMemory(field, cells, inputs + steps)
        self.rom = ProgramROM(field, self.program_rows, steps)
        self.rom_offset = self.memory.early_size - 1
        cursor = self.memory.early_size + self.rom.early_size - 1

        def allocate(count=1):
            nonlocal cursor
            out = tuple(range(cursor, cursor + count))
            cursor += count
            return out

        self.fetch_slots = tuple(tuple(self.rom_wire(i) for i in row) for row in self.rom.query_slots)
        self.state_slots = tuple((allocate(width), allocate(width), allocate(width))
                                 for _ in range(steps + 1))
        self.input_bits = tuple(allocate(width) for _ in range(inputs))
        self.memory_bits = tuple(allocate(width) for _ in range(steps))
        self.immediate_bits = tuple(allocate(width) for _ in range(steps))
        self.selector_slots = tuple(allocate(len(self.classes)) for _ in range(steps))
        self.output, = allocate()
        constraints = list(self.memory.deterministic)
        for constraint in self.rom.deterministic:
            constraints.append(Constraint(*(tuple((self.rom_wire(i), c) for i, c in form)
                                             for form in (constraint.left, constraint.right, constraint.output))))
        self.cpu_start, self.auxiliary = len(constraints), []
        one = ((0, 1),)

        def wire(slot):
            return ((slot, 1),)

        def enforce(left, right, output=()):
            constraints.append(Constraint(left, right, output))
            return len(constraints) - 1

        def equal(left, right=()):
            return enforce(left, one, right)

        def multiply(left, right):
            out, = allocate()
            enforce(left, right, wire(out))
            self.auxiliary.append((out, left, right))
            return wire(out)

        def pack(slots):
            return tuple((slot, 1 << bit) for bit, slot in enumerate(slots))

        for state in self.state_slots:
            for word in state:
                for slot in word:
                    enforce(wire(slot), wire(slot) + one)
        for word in self.input_bits + self.memory_bits + self.immediate_bits:
            for slot in word:
                enforce(wire(slot), wire(slot) + one)
        for word in self.state_slots[0]:
            for slot in word:
                equal(wire(slot))
        for bit, slot in enumerate(self.state_slots[-1][0]):
            equal(wire(slot), one if (len(program) - 1) >> bit & 1 else ())
        for address, (word, source) in enumerate(zip(self.input_bits, self.memory.input_slots)):
            equal(wire(source[0]), ((0, address),))
            equal(wire(source[1]), one)
            equal(wire(source[2]), pack(word))
        self.pc_binding_rows, self.immediate_binding_rows, self.store_binding_rows = [], [], []
        self.selector_match_rows = []
        for step, ((pc, a, b), (next_pc, next_a, next_b), value_bits, immediate, selected_slots,
                   (fetch_pc, opcode, argument)) in enumerate(zip(
                       self.state_slots, self.state_slots[1:], self.memory_bits,
                       self.immediate_bits, self.selector_slots, self.fetch_slots)):
            self.pc_binding_rows.append(equal(wire(fetch_pc), pack(pc)))
            self.immediate_binding_rows.append(equal(wire(argument), pack(immediate)))
            selectors = tuple(wire(slot) for slot in selected_slots)
            matches = []
            for j, selected in enumerate(selectors):
                enforce(selected, selected + one)
                matches.append(enforce(selected, wire(opcode) + ((0, j),)))
            self.selector_match_rows.append(tuple(matches))
            equal(tuple(term for selected in selectors for term in selected), one)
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
            increment, carry = [], one
            for slot in pc:
                increment.append(wire(slot) + carry)
                carry = multiply(wire(slot), carry)
            conditional = [inc + multiply(zero, inc + wire(arg))
                           for inc, arg in zip(increment, immediate)]
            state_terms = [[[] for _ in range(width)] for _ in range(3)]
            memory_select, store_select = [], []
            for (op, fixed_shift), selected in zip(self.classes, selectors):
                candidate_a, candidate_b = list(map(wire, a)), list(map(wire, b))
                candidate_pc = increment
                if op == 'SET_A':
                    candidate_a = list(map(wire, immediate))
                elif op == 'SET_B':
                    candidate_b = list(map(wire, immediate))
                elif op == 'SWAP':
                    candidate_a, candidate_b = candidate_b, candidate_a
                elif op == 'XOR':
                    candidate_a = [wire(x) + wire(y) for x, y in zip(a, b)]
                elif op == 'AND':
                    candidate_a = conjunction
                elif op == 'ADD':
                    candidate_a = addition
                elif op == 'ROR':
                    candidate_a = [wire(a[(bit + fixed_shift) % width]) for bit in range(width)]
                elif op == 'SHR':
                    candidate_a = [wire(a[bit + fixed_shift]) if bit + fixed_shift < width else ()
                                   for bit in range(width)]
                elif op == 'LOAD':
                    candidate_a = list(map(wire, value_bits))
                elif op == 'LOAD_B':
                    candidate_b = list(map(wire, value_bits))
                elif op == 'JMP':
                    candidate_pc = list(map(wire, immediate))
                elif op == 'JZ':
                    candidate_pc = conditional
                elif op == 'HALT':
                    candidate_pc = list(map(wire, pc))
                for terms, candidate in zip(state_terms, (candidate_pc, candidate_a, candidate_b)):
                    for collected, value in zip(terms, candidate):
                        collected.extend(multiply(selected, value))
                if op in ('LOAD', 'LOAD_B', 'STORE'):
                    memory_select.extend(selected)
                if op == 'STORE':
                    store_select.extend(selected)
            for word, terms in zip((next_pc, next_a, next_b), state_terms):
                for slot, selected in zip(word, terms):
                    equal(wire(slot), tuple(selected))
            address, write, value = self.memory.input_slots[inputs + step]
            enforce(tuple(memory_select), pack(b), wire(address))
            equal(wire(write), tuple(store_select))
            self.store_binding_rows.append(enforce(tuple(store_select), wire(value) + pack(a)))
            equal(wire(value), pack(value_bits))
        equal(wire(self.output), pack(self.state_slots[-1][1]))
        self.auxiliary = tuple(self.auxiliary)
        for name in ('pc_binding_rows', 'immediate_binding_rows', 'store_binding_rows', 'selector_match_rows'):
            setattr(self, name, tuple(getattr(self, name)))
        self.early_size, self.deterministic = cursor, tuple(constraints)
        self.rom_obligation = Obligation(4,
            tuple(tuple(self.rom_wire(i) for i in row) for row in self.rom.obligation.left),
            tuple(tuple(self.rom_wire(i) for i in row) for row in self.rom.obligation.right))
        self.obligations = self.memory.obligations + (self.rom_obligation,)
        self.circuit = ProductCircuit(field, cursor, self.obligations, self.deterministic)

    def rom_wire(self, index):
        return self.rom_offset + index if index else 0

    def advice(self, generator, execution, fetches=None, rom_order=None):
        require(type(execution) is Execution and type(execution.inputs) is tuple
                and len(execution.inputs) == self.inputs
                and all(type(v) is int and 0 <= v <= self.mask for v in execution.inputs), 'execution inputs')
        require(type(execution.states) is tuple and len(execution.states) == self.steps + 1
                and all(type(state) is tuple and len(state) == 3
                        and all(type(v) is int and 0 <= v <= self.mask for v in state)
                        for state in execution.states), 'execution states')
        if fetches is None:
            require(all(state[0] < len(self.program) for state in execution.states[:-1]), 'native fetch PC')
            fetches = tuple((state[0],) + self.program_rows[state[0]] for state in execution.states[:-1])
        rom = self.rom.advice(fetches, rom_order)
        values = list(self.memory.advice(generator, execution.accesses)) + list(rom[1:])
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
        for slots, (_, _, argument) in zip(self.immediate_bits, fetches):
            set_bits(slots, argument)
        for slots, (_, opcode, _) in zip(self.selector_slots, fetches):
            for j, slot in enumerate(slots):
                values[slot] = int(j == opcode)
        values[self.output] = execution.states[-1][1]

        def evaluate(form):
            out = 0
            for slot, coefficient in form:
                out ^= self.field.mul(values[slot], coefficient)
            return out

        for slot, left, right in self.auxiliary:
            values[slot] = self.field.mul(evaluate(left), evaluate(right))
        return tuple(values)

    def witness(self, generator, execution, challenges, input_pins=(), fetches=None, rom_order=None):
        return self.circuit.witness(self.advice(generator, execution, fetches, rom_order), challenges,
                                    self.public_inputs(generator, execution.states[-1][1], input_pins))
