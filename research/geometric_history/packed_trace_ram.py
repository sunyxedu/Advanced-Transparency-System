"""Recover a word data-flow graph from an addressed, branching execution of the public word ISA."""

from dataclasses import dataclass
from hashlib import sha256

import cbor2

from .counted_history import require
from .packed_trace_circuit import Circuit


@dataclass(frozen=True)
class Tape:
    steps: int
    hints: tuple

    def __post_init__(self):
        require(type(self.steps) is int and self.steps >= 0 and type(self.hints) is tuple
                and all(type(v) is int and v >= 0 for v in self.hints),"invalid public routing tape")

    def wire(self):
        return cbor2.dumps([self.steps,self.hints],canonical=True)

    @classmethod
    def parse(cls, data):
        require(type(data) is bytes,"invalid trace tape")
        value = cbor2.loads(data)
        require(type(value) is list and len(value) == 2 and type(value[0]) is int and value[0] >= 0
                and type(value[1]) is list and all(type(v) is int and v >= 0 for v in value[1]),
                "invalid public routing fields")
        tape = cls(value[0],tuple(value[1]))
        require(tape.wire() == data,"noncanonical routing tape")
        return tape


def observed(program, inputs, maximum):
    run = program.run(tuple(inputs),maximum,capture=True)
    require(run.halted,"incomplete honest program")
    hints = []
    for pc,a,b in run.execution.states[:-1]:
        op,_ = program.program[pc]
        if op in ("LOAD","LOAD_B","STORE"):
            hints.append(b)
        elif op == "JZ":
            hints.append((a & -a).bit_length())
    return Tape(run.steps,tuple(hints)),run


def run_wires(c, program, maximum, tape, inputs):
    grid = c.grid
    require(program.width == grid.width and type(maximum) is int and 0 <= tape.steps <= maximum
            and len(inputs) == program.inputs and all(type(i) is int and 0 <= i < len(c.gates) for i in inputs),
            "invalid program or trace extent")
    zero = c.const(0)
    slots = dict(enumerate(inputs))
    pc = 0
    a = b = zero
    hints = iter(tape.hints)
    for _ in range(tape.steps):
        op,arg = program.program[pc]
        require(op != "HALT","trace continues beyond HALT")
        pc += 1
        if op == "SET_A": a = c.const(arg)
        elif op == "SET_B": b = c.const(arg)
        elif op == "SWAP": a,b = b,a
        elif op == "XOR": a = c.xor(a,b)
        elif op == "AND": a = c.bit_and(a,b)
        elif op == "ADD": a = c.add(a,b)
        elif op == "ROR": a = c.rotate(a,arg)
        elif op == "SHR": a = c.shift_right(a,arg)
        elif op == "JMP": pc = arg
        elif op == "JZ":
            nz = next(hints,None)
            require(type(nz) is int and 0 <= nz <= grid.width,"missing or invalid zero-branch witness")
            if nz:
                c.equal(c.replicate(a,nz-1),c.const(c.mask))
            else:
                c.equal(a,zero)
                pc = arg
        elif op in ("LOAD","LOAD_B","STORE"):
            addr = next(hints,None)
            require(type(addr) is int and 0 <= addr < program.cells,"missing or invalid memory address")
            c.equal(b,c.const(addr))
            if op == "STORE": slots[addr] = a
            elif op == "LOAD": a = slots.get(addr,zero)
            else: b = slots.get(addr,zero)
        else:
            raise ValueError("unknown public instruction")
    require(program.program[pc][0] == "HALT" and next(hints,None) is None,"unfinished execution or surplus hints")
    return a,b,slots


def compile_run(grid, program, maximum, tape, *, fixed_inputs=(), registers=(), outputs=()):
    # The caller supplies the public program, resource bound, input pins and final claims.
    profile = [program.width,program.cells,program.inputs,program.program,maximum,
               fixed_inputs,registers,outputs,tape.wire()]
    context = sha256(b"word-ram-profile-v1"+cbor2.dumps(profile,canonical=True)).digest()
    c = Circuit(grid,context)
    zero = c.const(0)
    inputs = [c.input() for _ in range(program.inputs)]
    for i,value in fixed_inputs:
        require(type(i) is int and 0 <= i < program.inputs, "unknown public input")
        c.equal(inputs[i],c.const(value))
    a,b,slots = run_wires(c,program,maximum,tape,inputs)
    for name,value in registers:
        require(name in ("a","b"),"unknown public output register")
        c.equal(a if name == "a" else b,c.const(value))
    for addr,value in outputs:
        require(type(addr) is int and 0 <= addr < program.cells,"unknown public output address")
        c.equal(slots.get(addr,zero),c.const(value))
    return c
