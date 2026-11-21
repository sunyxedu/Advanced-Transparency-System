"""Connect SHA-256 compression witnesses in order and verify all fixed-template calls in batches."""

from dataclasses import dataclass
from functools import reduce

from .counted_history import require
from .packed_trace_batch import batch
from .word_sha256 import INITIAL, ROUND


def native_compress(state, data):
    mask = 0xffffffff
    def r(x,k): return ((x >> k) | (x << (32-k))) & mask
    old = [int.from_bytes(state[i:i+4],"big") for i in range(0,32,4)]
    words = [int.from_bytes(data[i:i+4],"big") for i in range(0,64,4)]
    for i in range(16,64):
        x,y = words[i-15],words[i-2]
        words.append((words[i-16]+(r(x,7)^r(x,18)^(x>>3))+words[i-7]+(r(y,17)^r(y,19)^(y>>10)))&mask)
    a,b,c,d,e,f,g,h = old
    for k,w in zip(ROUND,words,strict=True):
        u = (h+(r(e,6)^r(e,11)^r(e,25))+((e&f)^((~e)&g))+k+w)&mask
        v = ((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))&mask
        a,b,c,d,e,f,g,h = (u+v)&mask,a,b,c,(d+u)&mask,e,f,g
    return b"".join(((v+x)&mask).to_bytes(4,"big") for v,x in zip(old,(a,b,c,d,e,f,g,h),strict=True))


def compress_bits(c, source):
    require(len(source) == 768,"wrong SHA compression input width")
    zero,one = c.const(0),c.const(c.mask)
    def endian(bits):
        return [v for j in (24,16,8,0) for v in bits[j:j+8]]
    def const(x): return [one if (x >> i)&1 else zero for i in range(32)]
    def xor(x,y): return [c.xor(a,b) for a,b in zip(x,y,strict=True)]
    def both(x,y): return [c.bit_and(a,b) for a,b in zip(x,y,strict=True)]
    def rot(x,k): return x[k:]+x[:k]
    def shr(x,k): return x[k:]+[zero]*k
    def add(x,y):
        out, carry = [], zero
        for a,b in zip(x,y,strict=True):
            p = c.xor(a,b)
            out.append(c.xor(p,carry))
            carry = c.xor(c.bit_and(a,b),c.bit_and(p,carry))
        return out
    chunks = [endian(source[j:j+32]) for j in range(0,len(source),32)]
    initial, words = chunks[:8],chunks[8:]
    for i in range(16,64):
        x,y = words[i-15],words[i-2]
        s0 = xor(xor(rot(x,7),rot(x,18)),shr(x,3))
        s1 = xor(xor(rot(y,17),rot(y,19)),shr(y,10))
        words.append(reduce(add,(words[i-16],s0,words[i-7],s1)))
    a,b,v,d,e,f,g,h = initial
    for k,w in zip(ROUND,words,strict=True):
        choose = xor(g,both(e,xor(f,g)))
        majority = xor(both(a,b),both(v,xor(a,b)))
        s0 = xor(xor(rot(a,2),rot(a,13)),rot(a,22))
        s1 = xor(xor(rot(e,6),rot(e,11)),rot(e,25))
        t1 = reduce(add,(h,s1,choose,const(k),w))
        t2 = add(s0,majority)
        a,b,v,d,e,f,g,h = add(t1,t2),a,b,v,add(d,t1),e,f,g
    return [u for old,new in zip(initial,(a,b,v,d,e,f,g,h),strict=True) for u in endian(add(old,new))]


@dataclass(frozen=True, slots=True)
class Blob:
    size: int
    wires: tuple
    value: bytes | None


class SHA:
    def __init__(self, circuit, *, capture):
        self.c = circuit
        self.unit = circuit.grid.width//8
        require(self.unit and 32%self.unit == 0,"finite SHA layout needs word width dividing 256 bits")
        self.capture = capture
        self.inputs = []
        self.calls = []

    def _pieces(self, data):
        return [int.from_bytes(data[i:i+self.unit],"little") for i in range(0,len(data),self.unit)]

    def literal(self, data):
        return Blob(len(data),tuple(self.c.const(v) for v in self._pieces(data)),data)

    def private(self, size, value=None, *, pin=None):
        require(type(size) is int and size >= 0 and (not self.capture or type(value) is bytes and len(value) == size),
                "missing or incorrectly sized byte witness")
        wires = tuple(self.c.input() for _ in range((size+self.unit-1)//self.unit))
        if self.capture:
            self.inputs.extend(self._pieces(value))
        if size%self.unit:
            high = self.c.mask ^ ((1 << (8*(size%self.unit)))-1)
            self.c.equal(self.c.bit_and(wires[-1],self.c.const(high)),self.c.const(0))
        out = Blob(size,wires,value if self.capture else None)
        if pin is not None:
            self.claim(out,pin)
        return out

    def claim(self, blob, expected):
        require(type(expected) is bytes and len(expected) == blob.size,"wrong public byte claim")
        for wire,v in zip(blob.wires,self._pieces(expected),strict=True):
            self.c.equal(wire,self.c.const(v))

    def concat(self, first, second):
        if not first.size: return second
        if not second.size: return first
        off = 8*(first.size%self.unit)
        if off == 0:
            wires = first.wires+second.wires
        else:
            parts = list(first.wires)
            for v in second.wires:
                parts[-1] = self.c.xor(parts[-1],self.c.shift_left(v,off))
                parts.append(self.c.shift_right(v,self.c.grid.width-off))
            count = (first.size+second.size+self.unit-1)//self.unit
            wires = tuple(parts[:count])
        value = first.value+second.value if self.capture else None
        return Blob(first.size+second.size,wires,value)

    def digest(self, message):
        require(message.size < 1 << 61,"SHA message too long")
        pad = b"\x80"+bytes((55-message.size)%64)+(8*message.size).to_bytes(8,"big")
        framed = self.concat(message,self.literal(pad))
        state = self.literal(b"".join(w.to_bytes(4,"big") for w in INITIAL))
        for i in range(0,framed.size,64):
            block = framed.wires[i//self.unit:(i+64)//self.unit]
            value = native_compress(state.value,framed.value[i:i+64]) if self.capture else None
            output = self.private(32,value)
            self.calls.append((state.wires+block,output.wires))
            state = output
        return state

    def finish(self):
        return batch(self.c,self.calls,compress_bits)
