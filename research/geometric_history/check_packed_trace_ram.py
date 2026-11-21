"""Check public last-write routing, branches and final memory from detached line openings."""

from hashlib import sha256
import json

from .check_packed_trace_table import require_rejection
from .packed_trace_opening import Word, extract, read
from .packed_trace_ram import Tape, compile_run, observed
from .packed_trace_table import Grid
from .word_program import WordProgram


def main():
    programs = (
        (("SET_B",0),("LOAD_B",0),("LOAD",0),("JZ",9),("SET_B",1),("ADD",0),("ROR",2),
         ("SET_B",7),("STORE",0),("SET_B",7),("LOAD_B",0),("SWAP",0),("HALT",0)),
        (("SET_B",1),("LOAD",0),("SET_B",231),("XOR",0),("SHR",3),("SET_B",15),("AND",0),
         ("JMP",9),("SET_A",9),("HALT",0)),
    )
    cases = branches = 0
    for width in (8,16,32):
        grid = Grid(width)
        for code in programs:
            prog = WordProgram(width,16,3,code)
            for vals in ((2,91,0),(2,0,77),(0,12,16)):
                tape, run = observed(prog,vals,40)
                assert Tape.parse(tape.wire()) == tape
                lookup = ((7,run.memory[7]),)
                expected = (("a",run.state[1]),("b",run.state[2]))
                def compile_tape(raw, registers=expected):
                    return compile_run(grid,prog,40,Tape.parse(raw),fixed_inputs=((0,vals[0]),),
                                       registers=registers,outputs=lookup)
                c = compile_tape(tape.wire())
                word = Word(c,c.values(vals))
                seed = sha256(b"independent tape check"+word.root).digest()
                read(compile_tape(tape.wire()),word.root,seed,3,word.open(seed,3))
                assert extract(c,word.data) == vals
                mismatch = compile_tape(tape.wire(),(("a",run.state[1]^1),))
                wrong = Word(mismatch,mismatch.values(vals))
                require_rejection(lambda:extract(mismatch,wrong.data))
                require_rejection(lambda:compile_tape(Tape(tape.steps+1,tape.hints).wire()))
                if code == programs[0]:
                    bad = list(tape.hints)
                    bad[1] = (bad[1]+1)%prog.cells
                    lied = compile_tape(Tape(tape.steps,tuple(bad)).wire())
                    require_rejection(lambda:extract(lied,lied.materialize(lied.values(vals))))
                    branches += 1
                cases += 1
    print(json.dumps(dict(detached_executions=cases,false_final_registers_rejected=cases,
                          changed_dereferences_rejected=branches),indent=2))


if __name__ == "__main__":
    main()
