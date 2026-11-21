"""A bounded stateful word-program ABI for arbitrary computed keys on the original record bytes."""

from hashlib import sha256

import cbor2

from .counted_history import require
from .packed_trace_ram import observed, run_wires


class Policy:
    def __init__(self, program, capacity, initial, saved, count, buffers, maximum):
        self.program, self.capacity, self.initial, self.saved = program,capacity,tuple(initial),tuple(saved)
        self.count, self.buffers, self.maximum = count,tuple(buffers),maximum
        self.unit = program.width//8
        require(self.unit and program.width%8 == 0 and 0 < capacity <= program.mask
                and len(self.saved) == len(self.initial) and all(0 <= v <= program.mask for v in self.initial)
                and maximum > 0 and len(self.buffers) <= program.mask,"invalid source ABI")
        self.raw_slots = (capacity+self.unit-1)//self.unit
        require(program.inputs == len(self.initial)+1+self.raw_slots,"incorrect source input layout")
        require(all(0 <= slot < program.cells for slot in (count,*self.saved)),"invalid output or state slot")
        for length,base,size in self.buffers:
            require(0 <= length < program.cells and 1 <= size <= min(program.mask,1024) and 0 <= base
                    and base+(size+self.unit-1)//self.unit <= program.cells,"invalid key buffer")
        spec = [program.width,program.cells,program.program,capacity,self.initial,self.saved,count,self.buffers,maximum]
        self.identifier = sha256(b"packed-source-abi-v1"+cbor2.dumps(spec,canonical=True)).digest()
        self.state_tag = b"word-state-v1"+self.identifier

    def state_bytes(self, words):
        require(len(words) == len(self.initial) and all(type(w) is int and 0 <= w <= self.program.mask for w in words),
                "invalid source continuation")
        return b"".join(v.to_bytes(self.unit,"little") for v in words)

    def state_root(self, words):
        return sha256(self.state_tag+self.state_bytes(words)).digest()

    def derive(self, state, raw, *, routing=True):
        require(type(raw) is bytes and len(raw) <= self.capacity,"record exceeds public source profile")
        words = [int.from_bytes(raw[i:i+self.unit],"little") for i in range(0,len(raw),self.unit)]
        inputs = (*state,len(raw),*words,*([0]*(self.raw_slots-len(words))))
        if routing:
            tape,run = observed(self.program,inputs,self.maximum)
        else:
            tape,run = None,self.program.run(inputs,self.maximum)
            require(run.halted,"incomplete source evaluation")
        n = run.memory[self.count]
        require(n <= len(self.buffers),"source wrote too many keys")
        keys = []
        for length,base,limit in self.buffers[:n]:
            size = run.memory[length]
            require(1 <= size <= limit,"incorrect honest key size")
            data = b"".join(run.memory[base+i].to_bytes(self.unit,"little")
                          for i in range((size+self.unit-1)//self.unit))
            keys.append(data[:size])
        return tuple(run.memory[i] for i in self.saved),keys,tape

    def wire_step(self, c, state, raw, keys, tape):
        require(0 <= raw.size <= self.capacity and len(keys) <= len(self.buffers),"wrong claimed source result")
        zero = c.const(0)
        inputs = (*state,c.const(raw.size),*raw.wires,*([zero]*(self.raw_slots-len(raw.wires))))
        _,_,slots = run_wires(c,self.program,self.maximum,tape,inputs)
        c.equal(slots.get(self.count,zero),c.const(len(keys)))
        for key,(length,base,limit) in zip(keys,self.buffers):
            require(type(key) is bytes and 1 <= len(key) <= limit,"invalid declared key bytes")
            c.equal(slots.get(length,zero),c.const(len(key)))
            for i in range(0,len(key),self.unit):
                chunk = key[i:i+self.unit]
                word = slots.get(base+i//self.unit,zero)
                if len(chunk) < self.unit:
                    word = c.bit_and(word,c.const((1 << (8*len(chunk)))-1))
                c.equal(word,c.const(int.from_bytes(chunk,"little")))
        return tuple(slots.get(i,zero) for i in self.saved)
