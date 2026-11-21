"""Verify many invocations of one Boolean circuit after recording their connected input/output words."""

from .counted_history import require


def transpose(c, wires):
    """Exchange lane and word indices in a square binary array by swapping one index bit per stage."""
    w = c.grid.width
    require(len(wires) == w,"wrong transpose dimensions")
    result = list(wires)
    stride = 1
    while stride < w:
        high = c.const(sum(1 << j for j in range(w) if j & stride))
        for i in range(w):
            if i & stride:
                continue
            a,b = result[i],result[i+stride]
            swap = c.bit_and(c.xor(a,c.rotate(b,-stride)),high)
            result[i] = c.xor(a,swap)
            result[i+stride] = c.xor(b,c.rotate(swap,stride))
        stride *= 2
    return result


def batch(c, calls, kernel):
    """The output of an earlier invocation may be an input wire of a later one."""
    w = c.grid.width
    stages = 0
    for start in range(0,len(calls),w):
        group = list(calls[start:start+w])
        group.extend([group[0]]*(w-len(group)))
        source = [b for column in zip(*(args for args,_ in group),strict=True) for b in transpose(c,column)]
        outputs = [b for column in zip(*(out for _,out in group),strict=True) for b in transpose(c,column)]
        checks = kernel(c,source)
        require(len(checks) == len(outputs),"incorrect Boolean template arity")
        for actual,want in zip(checks,outputs,strict=True):
            c.equal(actual,want)
        stages += 1
    return stages
