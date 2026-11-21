"""Compare additive interpolation against direct Lagrange evaluation, including the omitted product sample."""

from hashlib import sha256
import json
from random import Random

import numpy as np

from .packed_line_opening import DualLineWord,read
from .packed_trace_circuit import Circuit
from .packed_trace_table import Grid


def main():
    rng = Random(517)
    checks = 0
    for w in (4,8,16,32,64,128,256,512,1024):
        g = Grid(w)
        words = [rng.getrandbits(w) for _ in range(5)]
        table = g.words(words)
        for i,value in enumerate(words):
            assert np.array_equal(table[:,:,i],g.word(value))
            checks += g.q**2
        for d in (g.nx,g.ny,2*g.ny-1):
            samples = np.array([[rng.randrange(g.q) for _ in range(7)] for _ in range(d)],dtype=np.uint8)
            assert np.array_equal(g.fast_extend(samples,d),g.extend(samples,d))
            checks += 7*g.q
    g = Grid(16)
    c = Circuit(g)
    i = c.input()
    for v in (1,319,4481):
        c.equal(c.bit_and(i,c.const(v)),c.const(7&v))
    word = DualLineWord(c,c.values([7]))
    seed = sha256(b"long public constant verification"+word.root).digest()
    packet = word.open(seed,24)
    read(c,word.root,seed,24,packet)
    assert c.public_tables and all(np.array_equal(v,g.word(c.gates[i][1])) for i,v in c.public_tables.items())
    print(json.dumps(dict(independent_field_values=checks,largest_word_bits=1024,checked_repetitions=24),indent=2))


if __name__ == "__main__":
    main()
