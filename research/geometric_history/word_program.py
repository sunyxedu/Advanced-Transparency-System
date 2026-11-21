"""Native execution of the exact word ISA used by the sparse CPU compiler.

Stopping at HALT and omitting recorded traces supports instruction counts;
neither mode is a proof or a low-memory cryptographic witness generator.
"""

from dataclasses import dataclass

from .counted_history import require


@dataclass(frozen=True)
class Execution:
    inputs: tuple
    states: tuple
    accesses: tuple


@dataclass(frozen=True)
class Run:
    state: tuple
    memory: tuple
    steps: int
    halted: bool
    opcodes: tuple
    execution: Execution | None


class WordProgram:
    def __init__(self, width, cells, inputs, program):
        require(type(width) is int and width >= 1, 'word width')
        require(type(cells) is int and 1 <= cells <= 1 << width, 'word address capacity')
        require(type(inputs) is int and 0 <= inputs <= cells, 'input word count')
        require(type(program) is tuple and 1 <= len(program) <= 1 << width, 'program size')
        constant, shift, jump = {'SET_A', 'SET_B'}, {'ROR', 'SHR'}, {'JMP', 'JZ'}
        ordinary = {'SWAP', 'XOR', 'AND', 'ADD', 'LOAD', 'LOAD_B', 'STORE', 'HALT'}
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
        self.width, self.cells, self.inputs, self.program = width, cells, inputs, program
        self.mask = (1 << width) - 1

    def request(self, pc, b):
        op, arg = self.program[pc]
        address = b if op in ('LOAD', 'LOAD_B', 'STORE') else 0
        require(address < self.cells, 'execution memory address')
        return op, arg, address

    def registers(self, pc, a, b, op, arg, value):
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
        elif op == 'LOAD_B':
            b = value
        return next_pc, a, b

    def run(self, inputs, steps, *, capture=False, stop_at_halt=True):
        require(type(inputs) is tuple and len(inputs) == self.inputs
                and all(type(v) is int and 0 <= v <= self.mask for v in inputs), 'input words')
        require(type(steps) is int and steps >= 0 and type(capture) is bool
                and type(stop_at_halt) is bool, 'native execution options')
        memory = [0] * self.cells
        accesses, states = [], []
        for address, value in enumerate(inputs):
            memory[address] = value
            if capture:
                accesses.append((address, 1, (value,)))
        pc, a, b, done = 0, 0, 0, 0
        if capture:
            states.append((pc, a, b))
        counts = {}
        for _ in range(steps):
            if stop_at_halt and self.program[pc][0] == 'HALT':
                break
            op, arg, address = self.request(pc, b)
            write = int(op == 'STORE')
            value = a if write else memory[address]
            if capture:
                accesses.append((address, write, (value,)))
            if write:
                memory[address] = value
            pc, a, b = self.registers(pc, a, b, op, arg, value)
            done += 1
            counts[op] = counts.get(op, 0) + 1
            if capture:
                states.append((pc, a, b))
        execution = Execution(inputs, tuple(states), tuple(accesses)) if capture else None
        return Run((pc, a, b), tuple(memory), done, self.program[pc][0] == 'HALT',
                   tuple(sorted(counts.items())), execution)
