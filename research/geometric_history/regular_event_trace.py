"""Oblivious sorted-memory verification. Bit planes pack distinct execution times in each word."""

from .counted_history import require


class Planes:
    def __init__(self,circuit,capture):
        self.c = circuit
        self.w = circuit.grid.width
        self.zero,self.one = circuit.const(0),circuit.const(circuit.mask)
        self.low_bit,self.high_bits = circuit.const(1),circuit.const(circuit.mask-1)
        self.index_bits = tuple(circuit.const(self._lane_bits(j)) for j in range(self.w.bit_length()-1))
        self.capture = capture
        self.inputs = []

    def const(self,value,bits):
        return tuple(self.one if value & (1 << j) else self.zero for j in range(bits))

    def field(self, values, bits, *, private):
        if not private or self.capture:
            require(len(values) == self.w and all(type(v) is int and 0 <= v < 1 << bits for v in values),
                    "invalid time-lane field")
            encoded = [sum(((v >> j)&1) << lane for lane,v in enumerate(values)) for j in range(bits)]
        if private:
            if self.capture:
                self.inputs.extend(encoded)
            return tuple(self.c.input() for _ in range(bits))
        return tuple(self.c.const(v) for v in encoded)

    def index(self,base,bits):
        # Reuse the short lane masks for every tile. High index bits are uniform across a tile.
        require(base%self.w == 0,"nonaligned time index")
        return tuple(self.index_bits[j] if j < len(self.index_bits)
                     else self.one if base & (1 << j) else self.zero for j in range(bits))

    def _lane_bits(self,j):
        period = 1 << j
        return (((1 << period)-1) << period)*(self.c.mask//((1 << (2*period))-1))

    def inv(self,u):
        return self.c.xor(u,self.one)

    def either(self,a,b):
        return self.c.xor(self.c.xor(a,b),self.c.bit_and(a,b))

    def select(self,s,yes,no):
        return tuple(self.c.xor(n,self.c.bit_and(s,self.c.xor(y,n))) for y,n in zip(yes,no,strict=True))

    def equal(self,a,b):
        same = self.one
        for x,y in zip(a,b,strict=True):
            same = self.c.bit_and(same,self.inv(self.c.xor(x,y)))
        return same

    def greater(self,a,b):
        gt = self.zero
        for x,y in zip(a,b,strict=True):
            # Process little-endian bit planes; the highest differing bit wins.
            gt = self.c.xor(self.c.bit_and(x,self.inv(y)),self.c.bit_and(self.inv(self.c.xor(x,y)),gt))
        return gt

    def add(self,a,b):
        bits,carry = [],self.zero
        for x,y in zip(a,b,strict=True):
            p = self.c.xor(x,y)
            bits.append(self.c.xor(p,carry))
            carry = self.c.xor(self.c.bit_and(x,y),self.c.bit_and(p,carry))
        return tuple(bits)

    def delay(self,tile,previous):
        return tuple(self.c.xor(self.c.bit_and(self.c.rotate(x,-1),self.high_bits),
                                self.c.bit_and(self.c.rotate(y,self.w-1),self.low_bit)) for x,y in zip(tile,previous,strict=True))


def sorted_events(p, tiles, key_width):
    """Fixed bitonic sorting; the key contains the circuit-derived unique original index."""
    tiles = list(tiles)
    n = len(tiles)*p.w
    require(n and n.bit_count() == 1,"sorting capacity must be a power of two")
    span = 2
    while span <= n:
        stride = span//2
        while stride:
            for i,a in enumerate(tiles):
                base = i*p.w
                if stride >= p.w:
                    if base & stride: continue
                    j = i ^ (stride//p.w)
                    b = tiles[j]
                    swap = p.greater(a[:key_width],b[:key_width]) if base&span == 0 else p.greater(b[:key_width],a[:key_width])
                    tiles[i],tiles[j] = p.select(swap,b,a),p.select(swap,a,b)
                else:
                    b = tuple(p.c.xor_stride(x,stride) for x in a)
                    gt = p.greater(a[:key_width],b[:key_width])
                    # For distinct keys, the lane wanting the maximum swaps exactly when gt is false.
                    side = p.index(base,n.bit_length())
                    want_max = p.c.xor(side[stride.bit_length()-1],side[span.bit_length()-1])
                    tiles[i] = p.select(p.c.xor(gt,want_max),b,a)
            stride //= 2
        span *= 2
    return tiles


def memory(p, events, address_bits, value_bits):
    """Each event tile gives (address planes, write bit, value planes). Initial contents are zero."""
    require(events,"empty memory witness")
    tiles = list(events)
    target = 1 << (len(tiles)-1).bit_length()
    # Dedicated all-one dummy address; callers reserve it for padding.
    dummy = p.const((1 << address_bits)-1,address_bits),p.one,p.const(0,value_bits)
    tiles.extend([dummy]*(target-len(tiles)))
    time_bits = max(1,(target*p.w-1).bit_length())
    keyed = []
    for i,(addr,write,values) in enumerate(tiles):
        require(len(addr) == address_bits and len(values) == value_bits,"invalid memory event width")
        # Little-endian comparison makes address the primary key, time the tiebreaker.
        keyed.append((*p.index(i*p.w,time_bits),*addr,write,*values))
    key_width = time_bits+address_bits
    ordered = sorted_events(p,keyed,key_width)
    prev_addr,prev_data = p.const(0,address_bits),p.const(0,value_bits)
    for row in ordered:
        addr = row[time_bits:key_width]
        write = row[key_width]
        data = row[key_width+1:]
        same = p.equal(addr,p.delay(addr,prev_addr))
        last = p.delay(data,prev_data)
        for v,old in zip(data,last,strict=True):
            p.c.equal(p.c.bit_and(p.inv(write),p.c.xor(v,p.c.bit_and(same,old))),p.zero)
        prev_addr,prev_data = addr,data
    return ordered
