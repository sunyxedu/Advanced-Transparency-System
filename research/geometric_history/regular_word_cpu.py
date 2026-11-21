"""One public circuit shape for any bounded execution of the short-word ISA, packed across time."""

from hashlib import sha256

import cbor2

from .counted_history import require
from .packed_trace_circuit import Circuit
from .regular_event_trace import Planes,memory


OPS = ("SET_A","SET_B","SWAP","XOR","AND","ADD","LOAD","LOAD_B","STORE","JMP","JZ","ROR","SHR","HALT")


def regular_run(grid,program,steps,*,fixed_inputs=(),registers=(),outputs=(),run=None):
    w,v = grid.width,program.width
    require(type(steps) is int and steps >= w and steps.bit_count() == 1,"invalid regular horizon")
    capture = run is not None
    if capture:
        require(run.execution is not None and run.steps == steps and run.halted
                and len(run.execution.states) == steps+1,"wrong native witness extent")
    model = [v,program.cells,program.inputs,program.program,steps,fixed_inputs,registers,outputs]
    c = Circuit(grid,sha256(b"regular-word-cpu-v1"+cbor2.dumps(model,canonical=True)).digest())
    p = Planes(c,capture)
    zero,one = p.zero,p.one
    z = p.const(0,v)
    mask = (1 << v)-1
    rom,initial,fetch,data = [],[],[],[]
    def valid_lanes(n):
        return one if n == w else c.const((1 << n)-1)
    def pad(vals,n):
        return list(vals)+[0]*(w-n)
    def initial_address(base,valid,rom_bit):
        return (*p.index(base,v),one if rom_bit else p.inv(valid),p.inv(valid))

    for base in range(0,len(program.program),w):
        segment = program.program[base:base+w]
        n = len(segment)
        valid = valid_lanes(n)
        args = p.field(pad([arg for _,arg in segment],n),v,private=False)
        ops = p.field(pad([OPS.index(op) for op,_ in segment],n),4,private=False)
        rom.append((initial_address(base,valid,True),one,(*args,*ops,valid)))
    pins = {}
    for addr,value in fixed_inputs:
        require(type(addr) is int and 0 <= addr < program.inputs and type(value) is int and 0 <= value <= mask,
                "invalid public input binding")
        pins.setdefault(addr//w,[]).append((addr%w,value))
    for base in range(0,program.inputs,w):
        n = min(w,program.inputs-base)
        valid = valid_lanes(n)
        values = pad(run.execution.inputs[base:base+n],n) if capture else None
        field = p.field(values,v,private=True)
        if n != w:
            for plane in field:
                c.equal(c.bit_and(plane,p.inv(valid)),zero)
        claims = pins.get(base//w,())
        if claims:
            prov = {}
            for lane,value in claims:
                require(lane not in prov or prov[lane] == value,"contradictory public inputs")
                prov[lane] = value
            selected = c.const(sum(1 << lane for lane in prov))
            for j,plane in enumerate(field):
                expected = sum(((x >> j)&1) << lane for lane,x in prov.items())
                c.equal(c.bit_and(plane,selected),c.const(expected))
        initial.append((initial_address(base,valid,False),one,(*field,*p.const(0,5))))

    previous = (z,z,z)
    for base in range(0,steps,w):
        if capture:
            states = run.execution.states[base:base+w]
            accesses = run.execution.accesses[program.inputs+base:program.inputs+base+w]
            ops = [program.program[state[0]] for state in states]
        def field(fn,bits):
            return p.field([fn(i) for i in range(w)] if capture else None,bits,private=True)
        pc = field(lambda i:states[i][0],v)
        a = field(lambda i:states[i][1],v)
        b = field(lambda i:states[i][2],v)
        opcode = field(lambda i:OPS.index(ops[i][0]),4)
        arg = field(lambda i:ops[i][1],v)
        value = field(lambda i:accesses[i][2][0],v)
        flag = {name:p.equal(opcode,p.const(i,4)) for i,name in enumerate(OPS)}
        fetch.append(((*pc,one,zero),zero,(*arg,*opcode,one)))

        touches = c.xor(c.xor(flag["LOAD"],flag["LOAD_B"]),flag["STORE"])
        if program.cells < 1 << v:
            c.equal(c.bit_and(touches,p.greater(b,p.const(program.cells-1,v))),zero)
        address = p.select(touches,b,z)
        for av,word in zip(a,value,strict=True):
            c.equal(c.bit_and(flag["STORE"],c.xor(av,word)),zero)
        data.append(((*address,zero,zero),flag["STORE"],(*value,*p.const(0,5))))

        rot,shift = a,a
        for j in range((v-1).bit_length()):
            d = 1 << j
            rot = p.select(arg[j],rot[d:]+rot[:d],rot)
            shift = p.select(arg[j],shift[d:]+(zero,)*d,shift)
        next_a = a
        for name,result in (("SET_A",arg),("SWAP",b),("XOR",tuple(c.xor(x,y) for x,y in zip(a,b))),
                            ("AND",tuple(c.bit_and(x,y) for x,y in zip(a,b))),("ADD",p.add(a,b)),
                            ("ROR",rot),("SHR",shift),("LOAD",value)):
            next_a = p.select(flag[name],result,next_a)
        next_b = p.select(flag["LOAD_B"],value,p.select(flag["SET_B"],arg,p.select(flag["SWAP"],a,b)))
        jump = c.xor(flag["JMP"],c.bit_and(flag["JZ"],p.equal(a,z)))
        next_pc = p.select(flag["HALT"],pc,p.select(jump,arg,p.add(pc,p.const(1,v))))
        following = next_pc,next_a,next_b
        for now,nxt,prev in zip((pc,a,b),following,previous,strict=True):
            for u,y in zip(now,p.delay(nxt,prev),strict=True): c.equal(u,y)
        previous = following

    terminal = [("pc",len(program.program)-1),*registers]
    top = c.const(1 << (w-1))
    for name,value in terminal:
        require(name in ("pc","a","b") and type(value) is int and 0 <= value <= mask,"invalid final register")
        for j,bit in enumerate(previous[("pc","a","b").index(name)]):
            c.equal(c.bit_and(bit,top),top if value & (1 << j) else zero)
    final = []
    for base in range(0,len(outputs),w):
        part = outputs[base:base+w]
        n = len(part)
        require(all(type(a) is int and 0 <= a < program.cells for a,_ in part),"invalid final memory address")
        valid = valid_lanes(n)
        addr = p.field(pad([a for a,_ in part],n),v,private=False)
        value = p.field(pad([x for _,x in part],n),v,private=False)
        final.append(((*addr,p.inv(valid),p.inv(valid)),p.inv(valid),(*value,*p.const(0,5))))
    memory(p,[*rom,*initial,*fetch,*data,*final],v+2,v+5)
    return c,p.inputs
