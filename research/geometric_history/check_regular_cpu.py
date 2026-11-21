"""Verify different private memory and branch traces against one public packed CPU topology."""

from dataclasses import replace
from hashlib import sha256
import json

from .packed_line_opening import DualLineWord,read
from .packed_trace_table import Grid
from .regular_word_cpu import regular_run
from .word_program import WordProgram


def main():
    grid = Grid(8)
    code = (("SET_B",0),("LOAD_B",0),("LOAD",0),("JZ",13),("SET_B",1),("ADD",0),("ROR",3),("SHR",1),
            ("SET_B",3),("STORE",0),("LOAD_B",0),("SWAP",0),("JMP",15),("SET_B",3),("STORE",0),("HALT",0))
    p = WordProgram(8,5,3,code)
    steps = 16
    public,_ = regular_run(grid,p,steps)
    failures = 0
    for words in ((2,7,0),(2,7,31),(1,7,31),(0,1,0)):
        run = p.run(words,steps,capture=True,stop_at_halt=False)
        c,inputs = regular_run(grid,p,steps,run=run)
        assert c.profile() == public.profile()
        vals = c.values(inputs)
        assert all(vals[u] == vals[v] for u,v in c.equalities)
        for relation in ("address-value","state","output"):
            fake = run
            extra = {}
            if relation == "address-value":
                accesses = list(run.execution.accesses)
                addr,wr,old = accesses[p.inputs+2]
                accesses[p.inputs+2] = (addr,wr,(old[0]^1,))
                fake = replace(run,execution=replace(run.execution,accesses=tuple(accesses)))
            elif relation == "state":
                states = list(run.execution.states)
                pc,a,b = states[4]
                states[4] = (pc,a^1,b)
                fake = replace(run,execution=replace(run.execution,states=tuple(states)))
            else:
                extra["outputs"] = ((3,run.memory[3]^1),)
            bad,wit = regular_run(grid,p,steps,run=fake,**extra)
            values = bad.values(wit)
            assert any(values[u] != values[v] for u,v in bad.equalities)
            failures += 1
    claims = dict(fixed_inputs=((0,words[0]),),registers=(("a",run.state[1]),),outputs=((3,run.memory[3]),))
    c,inputs = regular_run(grid,p,steps,run=run,**claims)
    word = DualLineWord(c,c.values(inputs))
    seed = sha256(b"regular terminal trial"+word.root).digest()
    packet = word.open(seed,1)
    verifier,_ = regular_run(grid,p,steps,**claims)
    lines,siblings = read(verifier,word.root,seed,1,packet)
    print(json.dumps(dict(private_executions=4,changed_claims_rejected=failures,lanes=grid.width,
                          steps=steps,polynomial_tables=len(c.gates)+len(c.aux),authenticated_lines=lines,
                          sibling_digests=siblings,packet_bytes=len(packet)),indent=2))


if __name__ == "__main__":
    main()
