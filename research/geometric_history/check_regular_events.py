"""Compare a witness-independent packed memory network with an ordinary chronological memory."""

from hashlib import sha256
import json
from random import Random

from .packed_line_opening import DualLineWord,read
from .packed_trace_circuit import Circuit
from .packed_trace_table import Grid
from .regular_event_trace import Planes,memory


def graph(grid,n,events=None):
    c = Circuit(grid,b"regular memory check")
    p = Planes(c,events is not None)
    tiles = []
    for i in range(0,n,p.w):
        part = events[i:i+p.w] if events is not None else ()
        a = p.field([x[0] for x in part],4,private=True)
        write, = p.field([x[1] for x in part],1,private=True)
        v = p.field([x[2] for x in part],5,private=True)
        tiles.append((a,write,v))
    ordered = memory(p,tiles,4,5)
    return c,p.inputs,ordered


def main():
    rng = Random(510)
    cases = faults = 0
    for w in (4,8,16):
        grid = Grid(w)
        for n in (w,2*w,3*w,8*w):
            mem,ev = {},[]
            for t in range(n):
                addr = rng.randrange(10)
                write = int(t%3 == 1 or t%7 == 2)
                v = rng.randrange(32) if write else mem.get(addr,0)
                if write: mem[addr] = v
                ev.append((addr,write,v))
            c,inputs,ordered = graph(grid,n,ev)
            vals = c.values(inputs)
            assert all(vals[i] == vals[j] for i,j in c.equalities)
            assert c.profile() == graph(grid,n)[0].profile()
            padded = len(ordered)*w
            time_bits = (padded-1).bit_length()
            decoded = []
            for tile in ordered:
                for lane in range(w):
                    fields = tuple((vals[id] >> lane)&1 for id in tile)
                    word = lambda offset,k:sum(fields[offset+b] << b for b in range(k))
                    decoded.append((word(time_bits,4),word(0,time_bits),word(time_bits+4,1),word(time_bits+5,5)))
            assert decoded == sorted((a,t,wr,v) for t,(a,wr,v) in enumerate(ev+[(15,1,0)]*(padded-n)))
            cases += 1
            changed = [(ev[0][0],0,1)]+ev[1:]
            bad,inputs,_ = graph(grid,n,changed)
            vals = bad.values(inputs)
            assert any(vals[i] != vals[j] for i,j in bad.equalities)
            faults += 1
            if w == 8 and n == 16:
                c,inputs,_ = graph(grid,n,ev)
                word = DualLineWord(c,c.values(inputs))
                seed = sha256(word.root+b"regular memory").digest()
                read(graph(grid,n)[0],word.root,seed,2,word.open(seed,2))
    print(json.dumps(dict(sorted_memory_traces=cases,changed_reads_rejected=faults),indent=2))


if __name__ == "__main__":
    main()
