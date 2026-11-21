"""Verify sparse row/column commitments, independent layouts and extraction from agreeing columns."""

from hashlib import sha256
import json

import cbor2
import numpy as np

from .check_packed_trace_table import require_rejection
from .packed_line_opening import DualLineWord, extract, read
from .packed_trace_circuit import Circuit
from .packed_trace_opening import StreamingWord
from .packed_trace_table import Grid


def main():
    profiles = []
    for width in (4,8,16,32,64):
        g = Grid(width)
        c = Circuit(g)
        x,y = c.input(),c.input()
        out = c.rotate(c.add(x,y),3)
        v = c.values((3,7))[out]
        c.equal(out,c.const(v))
        vals = c.values((3,7))
        word = DualLineWord(c,vals,13)
        cell_word = StreamingWord(c,vals,13)
        assert word.root != cell_word.root
        seed = sha256(b"layout check"+word.root).digest()
        packet = word.open(seed,1)
        count,siblings = read(c,word.root,seed,1,packet)
        assert count == 2
        blocks,frontier = cbor2.loads(packet)
        blocks[0] = bytes([blocks[0][0]^1])+blocks[0][1:]
        require_rejection(lambda:read(c,word.root,seed,1,cbor2.dumps([blocks,frontier],canonical=True)))
        full = c.materialize(vals)
        rows,cols = full.copy(),full.copy()
        # All disclosed lines in each layout remain valid univariate polynomials.
        rows[0,:,0] ^= 1
        cols[:,1,1] ^= 1
        assert extract(c,rows,cols) == (3,7)
        profiles.append([width,len(packet),len(cell_word.open(seed,1)),siblings])
    g = Grid(4)
    c = Circuit(g)
    x,y = c.input(),c.input()
    z = c.bit_and(x,y)
    vals = c.values((3,5))
    vals[z] ^= 1
    wrong = c.materialize(vals)
    rows,cols = wrong.copy(),wrong.copy()
    rows[1,:,z] ^= 1
    accepted = 0
    for a in range(g.q):
        for b in range(g.q):
            try:
                c.test_lines(a,b,rows[a],cols[:,b])
            except ValueError:
                continue
            accepted += 1
    assert 16*accepted <= 15*g.q*g.q
    require_rejection(lambda:extract(c,rows,cols))
    print(json.dumps(dict(width_dual_bytes_cell_bytes_siblings=profiles,disagreeing_trials=g.q*g.q,
                          false_native_product_accepts=accepted),indent=2))


if __name__ == "__main__":
    main()
