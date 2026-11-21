"""Check decoded bit operations, sampled identities and detached field-grid authentication."""

from hashlib import sha256
import json
from random import Random

import cbor2
import numpy as np

from .packed_trace_circuit import Circuit
from .packed_trace_opening import StreamingWord, Word, extract, read
from .packed_trace_table import Grid


def require_rejection(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("accepted an inconsistent encoded execution")


def main():
    rng = Random(462)
    ops = openings = 0
    for width in (4,8,16,32,64):
        g = Grid(width)
        c = Circuit(g)
        x,y = c.input(),c.input()
        z = c.add(x,y)
        rs = [c.rotate(z,k) for k in range(width)]
        ss = [c.shift_right(z,k) for k in range(width)]
        probes = [c.replicate(z,k) for k in range(width)]
        for _ in range(6):
            u,v = rng.randrange(1 << width),rng.randrange(1 << width)
            vals = c.values([u,v])
            s = (u+v) & c.mask
            for k in range(width):
                assert vals[rs[k]] == ((s >> k) | (s << (width-k))) & c.mask
                assert vals[ss[k]] == s >> k
                assert vals[probes[k]] == (c.mask if s & (1 << k) else 0)
                ops += 3
        c.equal(z,c.const(s))
        word = Word(c,c.values([u,v]))
        seed = sha256(word.root+b"test seed").digest()
        packet = word.open(seed,3)
        if width <= 16:
            streamed = StreamingWord(c,c.values([u,v]),7)
            assert streamed.root == word.root and streamed.open(seed,3) == packet
        assert read(c,word.root,seed,3,packet)[0] > g.q
        assert extract(c,word.data) == (u,v)
        blocks,sibs = cbor2.loads(packet)
        blocks[0] = bytes([blocks[0][0]^1])+blocks[0][1:]
        require_rejection(lambda:read(c,word.root,seed,3,cbor2.dumps([blocks,sibs],canonical=True)))
        openings += 1

    g = Grid(4)
    c = Circuit(g)
    x,y = c.input(),c.input()
    z = c.bit_and(x,y)
    vals = c.values([3,5])
    vals[z] ^= 1
    wrong = Word(c,vals)
    accepted = 0
    for a in range(g.q):
        for b in range(g.q):
            try:
                c.test_lines(a,b,wrong.data[a],wrong.data[:,b])
            except ValueError:
                continue
            accepted += 1
    assert accepted <= max(g.nx+g.ny-2,2*g.ny-2)*g.q
    require_rejection(lambda:extract(c,wrong.data))
    honest = c.materialize(c.values([3,5]))
    # One bad intersection leaves enough exactly correct rows and columns to recover all inputs.
    honest[0,0,0] ^= np.uint8(1)
    assert extract(c,honest) == (3,5)
    # Damage all but the necessary common lines. Those lines still fix every polynomial.
    original = c.materialize(c.values([3,5]))
    original[g.nx:,2*g.ny-1:,:] ^= np.uint8(3)
    assert extract(c,original) == (3,5)
    print(json.dumps(dict(native_gate_results=ops,detached_profiles=openings,all_bad_product_coins=g.q*g.q,
                          accepted_bad_product_coins=accepted),indent=2))


if __name__ == "__main__":
    main()
