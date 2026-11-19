"""Sequential Elias–Fano coding for known-cardinality original positions in a bounded window."""

from packed_digit_runs import require


def geometry(low,high,n):
    require(type(low) is int and type(high) is int and 0 <= low <= high <= 1 << 64
            and type(n) is int and 0 <= n <= high-low,"invalid position envelope")
    if n == 0:
        return 0,0,0
    bits = ((high-low)//n).bit_length()-1
    upper = ((high-low-1) >> bits)+n
    return bits,(bits*n+7)//8,upper


def encode(low,high,positions):
    width, low_bytes, upper_bits = geometry(low,high,len(positions))
    upper = bytearray((upper_bits+7)//8)
    lower, pending, fill, previous = bytearray(),0,0,low-1
    for i,p in enumerate(positions):
        require(type(p) is int and previous < p < high,"unordered original positions")
        previous = p
        value = p-low
        pending |= (value & ((1 << width)-1)) << fill
        fill += width
        while fill >= 8:
            lower.append(pending & 255)
            pending >>= 8
            fill -= 8
        bit = (value >> width)+i
        upper[bit//8] |= 1 << (bit%8)
    if fill:
        lower.append(pending)
    require(len(lower)==low_bytes,"wrong packed low length")
    return bytes(lower+upper)


def decode(low,high,n,data):
    width,low_bytes,upper_bits = geometry(low,high,n)
    require(type(data) is bytes and len(data)==low_bytes+(upper_bits+7)//8,"wrong position byte length")
    out = []
    pos, pending, fill = 0,0,0
    for j,byte in enumerate(data[low_bytes:]):
        while byte:
            bit = byte & -byte
            at = j*8+bit.bit_length()-1
            require(at < upper_bits and len(out) < n,"incorrect unary position")
            while fill < width:
                require(pos < low_bytes,"incomplete low position")
                pending |= data[pos] << fill
                pos += 1
                fill += 8
            v = low+((at-len(out)) << width)+(pending & ((1 << width)-1))
            pending >>= width
            fill -= width
            require((not out or out[-1] < v) and low <= v < high,"invalid decoded ordinal")
            out.append(v)
            byte ^= bit
    require(len(out)==n and pos==low_bytes and pending==0,"noncanonical position tail")
    return tuple(out)
