"""Check transposed call identities including linked SHA chains, padding boundaries and a detached opening."""

from hashlib import sha256
import json
from random import Random

from .packed_sha_calls import SHA
from .packed_trace_batch import transpose
from .packed_trace_circuit import Circuit
from .packed_trace_opening import StreamingWord, read
from .packed_trace_table import Grid


def main():
    rng = Random(359)
    transposes = calls = 0
    for width in (4,8,16,32,64):
        c = Circuit(Grid(width))
        inputs = [c.input() for _ in range(width)]
        out = transpose(c,inputs)
        for _ in range(4):
            words = [rng.randrange(1 << width) for _ in inputs]
            vals = c.values(words)
            assert [vals[i] for i in out] == [sum(((word >> j)&1) << a for a,word in enumerate(words))
                                              for j in range(width)]
            transposes += 1
    for width in (8,16,32):
        c = Circuit(Grid(width))
        s = SHA(c,capture=True)
        last = s.literal(b"")
        for n in (0,1,7,55,56,64,65):
            raw = rng.randbytes(n)
            full = last.value+raw
            original = s.private(n,raw)
            last = s.digest(s.concat(last,original))
            assert last.value == sha256(full).digest()
            s.claim(last,sha256(full).digest())
        calls += len(s.calls)
        s.finish()
        vals = c.values(s.inputs)
        assert all(vals[u] == vals[v] for u,v in c.equalities)

    def compile_case(capture):
        c = Circuit(Grid(8))
        s = SHA(c,capture=capture)
        msg = s.private(1,b"x" if capture else None)
        result = s.digest(msg)
        s.claim(result,sha256(b"x").digest())
        s.finish()
        return c,s
    c,s = compile_case(True)
    word = StreamingWord(c,c.values(s.inputs),256)
    seed = sha256(b"external packed SHA test"+word.root).digest()
    packet = word.open(seed,1)
    check,_ = compile_case(False)
    assert check.profile() == c.profile()
    cells,siblings = read(check,word.root,seed,1,packet)
    print(json.dumps(dict(transposes=transposes,linked_compressions=calls,proof_columns=cells,
                          opaque_siblings=siblings,packet_bytes=len(packet),
                          word_tables=len(c.gates)+len(c.aux),grid_side=c.grid.q),indent=2))


if __name__ == "__main__":
    main()
