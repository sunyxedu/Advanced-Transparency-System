"""Finite-field erasure repair for variable-length ordered rows, with independent parity-column prefixes."""

from array import array
from functools import lru_cache
import sys

from packed_digit_runs import require


ORDER = 65535
POLYNOMIAL = 0x1100B


@lru_cache(maxsize=1)
def tables():
    exp = array('H', [0]) * (2 * ORDER)
    log = array('H', [0]) * (ORDER + 1)
    v = 1
    for i in range(ORDER):
        require(not i or v != 1, 'field generator has short period')
        exp[i] = v
        log[v] = i
        v <<= 1
        if v > ORDER:
            v ^= POLYNOMIAL
    require(v == 1, 'incorrect primitive polynomial')
    exp[ORDER:] = exp[:ORDER]
    return exp, log


def mul(a, b):
    if not a or not b:
        return 0
    exp, log = tables()
    return exp[log[a] + log[b]]


def inverse(a):
    require(a != 0, 'singular GF(2^16) erasure matrix')
    exp, log = tables()
    return exp[ORDER - log[a]]


def unpack(data):
    require(type(data) is bytes and len(data) % 2 == 0, 'invalid 16-bit parity column')
    array16 = array('H')
    array16.frombytes(data)
    if sys.byteorder != 'little':
        array16.byteswap()
    return array16


def pack(values):
    words = array('H', values)
    if sys.byteorder != 'little':
        words.byteswap()
    return words.tobytes()


def extent(length):
    return (length + 1) // 2


def declared(lengths, budget):
    require(type(budget) is int and 0 <= budget <= len(lengths) <= ORDER and
            all(type(n) is int and n >= 0 for n in lengths), 'bad maximum raw erasures')
    return tuple(sorted((extent(n) for n in lengths), reverse=True)[:budget])


def common(lengths, erasures):
    require(len(lengths) <= ORDER and all(type(n) is int and n >= 0 for n in lengths), 'invalid source row lengths')
    shares = []
    for values in erasures:
        points = tuple(values)
        require(len(set(points)) == len(points) and all(type(i) is int and 0 <= i < len(lengths) for i in points),
                'duplicate or unknown erased position')
        shares.append(sorted((extent(lengths[i]) for i in points), reverse=True))
    return tuple(max((s[j] if j < len(s) else 0 for s in shares), default=0)
                 for j in range(max(map(len,shares),default=0)))


def columns(rows, limits):
    """The parity data depends only on the original records and the public lane lengths."""
    require(len(limits) <= len(rows) <= ORDER and all(type(x) is int and x >= 0 for x in limits)
            and all(a >= b for a,b in zip(limits,limits[1:])), 'invalid GF16 block or parity lengths')
    exp, log = tables()
    values = [array('H', [0]) * m for m in limits]
    for pos, row in enumerate(rows):
        require(row is None or type(row) is bytes, 'invalid available source row')
        if not row or not limits or not limits[0]:
            continue
        row = row[:2*limits[0]]
        words = unpack(row + (b'\0' if len(row) & 1 else b''))
        for k, result in enumerate(values):
            count = min(len(words), len(result))
            if k == 0 or pos == 0:
                for j in range(count):
                    result[j] ^= words[j]
            else:
                factor = (k * pos) % ORDER
                for j in range(count):
                    if words[j]:
                        result[j] ^= exp[factor + log[words[j]]]
    return [pack(x) for x in values]


def inverse_matrix(positions):
    """Vandermonde with alpha^position as the distinct code point."""
    exp, _ = tables()
    n = len(positions)
    matrix = [[exp[(i*p) % ORDER] for p in positions] + [int(i == j) for j in range(n)]
              for i in range(n)]
    for j in range(n):
        pivot = next(i for i in range(j,n) if matrix[i][j])
        matrix[j], matrix[pivot] = matrix[pivot], matrix[j]
        scale = inverse(matrix[j][j])
        matrix[j] = [mul(scale,v) for v in matrix[j]]
        for i in range(n):
            if i != j and matrix[i][j]:
                scale = matrix[i][j]
                matrix[i] = [v ^ mul(scale,w) for v,w in zip(matrix[i],matrix[j],strict=True)]
    return [row[n:] for row in matrix]


def restore(known, lengths, parity):
    """Recover missing values (None) when all other values and true byte lengths are known."""
    require(len(known) == len(lengths) <= ORDER and all(type(l) is int and l >= 0 for l in lengths)
            and all(v is None or type(v) is bytes and len(v)==l for v,l in zip(known,lengths,strict=True)),
            'invalid length or known row')
    holes = [i for i,row in enumerate(known) if row is None]
    limits = [extent(lengths[i]) for i in sorted(holes, key=lengths.__getitem__, reverse=True)]
    require(len(parity)>=len(holes) and all(type(v) is bytes and len(v)%2==0 for v in parity)
            and all(len(buf)>=2*n for buf,n in zip(parity,limits)), 'insufficient shared column prefix')
    # Only the personal prefix of each common column is necessary.
    local = columns(known, limits)
    delta = [array('H',(x ^ y for x,y in zip(unpack(v[:2*n]),unpack(w),strict=True)))
             for v,w,n in zip(parity[:len(limits)],local,limits,strict=True)]
    buffers = {p:array('H') for p in holes}
    previous, matrix = None, []
    for j in range(max(limits,default=0)):
        active = tuple(p for p in holes if j < extent(lengths[p]))
        if len(active) == 1:
            buffers[active[0]].append(delta[0][j])
            continue
        if active != previous:
            matrix = inverse_matrix(active)
            previous = active
        for p,row in zip(active,matrix,strict=True):
            v = 0
            for k,coef in enumerate(row):
                v ^= mul(coef,delta[k][j])
            buffers[p].append(v)
    out = list(known)
    for p, vector in buffers.items():
        data = pack(vector)
        require(not any(data[lengths[p]:]), 'invalid recovered byte padding')
        out[p] = data[:lengths[p]]
    return out


def length_size(rows):
    return max(1, (max(map(len,rows),default=0).bit_length()+15)//16)


def variable_sheet(rows, limits):
    require(all(type(v) is bytes for v in rows), 'invalid original byte rows')
    limbs = length_size(rows)
    encoded = [len(v).to_bytes(2*limbs,'little') for v in rows]
    return [limbs, columns(encoded, [limbs]*len(limits)), columns(rows,limits)]


def variable_restore(known, sheet):
    require(type(sheet) is list and len(sheet)==3, 'invalid GF16 variable-row sheet')
    limbs, length_parity, data_parity = sheet
    require(type(limbs) is int and 1 <= limbs <= 4, 'unsupported length limb count')
    size = 2 * limbs
    encoded = [None if row is None else len(row).to_bytes(size,'little') for row in known]
    recovered = restore(encoded, [size]*len(known), length_parity)
    lengths = [int.from_bytes(v,'little') for v in recovered]
    return restore(known,lengths,data_parity)
