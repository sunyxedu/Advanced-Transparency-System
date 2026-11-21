"""Stateless SIS vector openings through the unique dyadic sibling separating two indices."""

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from math import isqrt
from os import urandom
from secrets import randbelow
from struct import pack, unpack

from Crypto.Util.number import isPrime
import numpy as np

import external_prefix_caps as caps
from packed_digit_runs import require


def random_box(rows, cols, lo, hi):
    """Independent exact uniform entries; rejection removes modulo bias."""
    width = hi-lo+1
    require(0 < width < 1 << 63, "unsupported box width")
    stop = (1 << 64) - (1 << 64) % width
    out = np.empty(rows*cols, dtype=np.int64)
    at = 0
    while at < out.size:
        draw = np.frombuffer(urandom(8*(out.size-at)), dtype="<u8")
        if stop < 1 << 64:
            draw = draw[draw < np.uint64(stop)]
        out[at:at+draw.size] = (draw % np.uint64(width)).astype(np.int64) + lo
        at += draw.size
    return out.reshape(rows, cols)


def uniform(rows, cols, modulus):
    return np.array([randbelow(modulus) for _ in range(rows*cols)], dtype=object).reshape(rows,cols)


def interval(size, heap):
    height = heap.bit_length()-1
    width = size >> height
    return (heap-(1 << height))*width, width


@dataclass(frozen=True, slots=True)
class Parameters:
    dimension: int
    q: int
    statistical_bits: int
    capacity: int
    gadget_bits: int = 1
    trapdoor_bits: int = 1

    def __post_init__(self):
        require(all(type(v) is int for v in (self.dimension,self.q,self.statistical_bits,self.capacity,self.gadget_bits,
                                             self.trapdoor_bits)) and 1 <= self.gadget_bits <= 30 and 1 <= self.trapdoor_bits <= 30 and
                1 <= self.dimension and 8 <= self.statistical_bits and self.capacity >= 1 and
                self.capacity.bit_count() == 1 and self.q > 2 and isPrime(self.q, false_positive_prob=2**-128),
                "invalid SIS setup profile")
        require(self.q > 2*self.bound and self.bound < (1 << 31), "unsupported preimage box or modulus")

    @property
    def w(self):
        return self.dimension*self.digits

    @property
    def digits(self):
        return (self.q.bit_length()+self.gadget_bits-1)//self.gadget_bits

    @property
    def mbar(self):
        entropy = self.dimension*self.q.bit_length() + 2*self.statistical_bits + 2*self.w.bit_length()
        return (entropy+self.trapdoor_bits-1)//self.trapdoor_bits

    @property
    def m(self):
        return self.mbar+self.w

    @property
    def bound(self):
        return 2*self.m*self.correction

    @property
    def correction(self):
        return ((1 << self.gadget_bits)-1)*self.w*((1 << self.trapdoor_bits)-1)

    def point_bound(self, size):
        return (size-1)*self.m*self.bound**2*32*255

    def sis_bound(self, size):
        coordinate = (3*size-2)*self.m*self.bound**2*32*255
        squared = self.m*coordinate**2 + 32*255**2
        return isqrt(squared)+int(isqrt(squared)**2 != squared)


class Trapdoor:
    def __init__(self, p):
        self.p = p
        n, bits = p.dimension, p.digits
        left = uniform(n, p.mbar, p.q)
        self.r = random_box(p.mbar, p.w, 0, (1 << p.trapdoor_bits)-1)
        g = np.zeros((n,p.w), dtype=object)
        for j in range(n):
            g[j,j*bits:(j+1)*bits] = [1 << (k*p.gadget_bits) for k in range(bits)]
        self.a = np.concatenate((left,(g-left@self.r) % p.q), axis=1)

    def preimages(self, target):
        p = self.p
        cols = target.shape[1]
        result = np.empty((p.m,cols), dtype=np.int32)
        pending = np.arange(cols)
        bits = p.digits
        while len(pending):
            x = random_box(p.m, len(pending), -p.bound, p.bound+p.correction)
            syndrome = (self.a@x-target[:,pending]) % p.q
            digits = np.empty((p.dimension,bits,len(pending)), dtype=np.int64)
            for j in range(bits):
                digits[:,j,:] = (syndrome >> (j*p.gadget_bits)) & ((1 << p.gadget_bits)-1)
            digits = digits.reshape(p.w,len(pending))
            x[:p.mbar] -= self.r@digits
            x[p.mbar:] -= digits
            ok = (np.abs(x) <= p.bound).all(axis=0)
            result[:,pending[ok]] = x[:,ok]
            pending = pending[~ok]
        return result


@dataclass(slots=True)
class Matrices:
    a: list
    u: list
    b: list
    t: list
    z: list

    @classmethod
    def generate(cls, p, size):
        positions = [Trapdoor(p) for _ in range(size)]
        subtrees = [None] + [Trapdoor(p) for _ in range(2*size-1)]
        a = [v.a for v in positions]
        u = [uniform(p.dimension,32,p.q) for _ in range(size)]
        b = [None] + [v.a for v in subtrees[1:]]
        t = [[positions[i].preimages(b[((size+i) >> h)^1]) for h in range(size.bit_length()-1)]
             for i in range(size)]
        z = [None]
        for heap in range(1,2*size):
            start, width = interval(size,heap)
            block = subtrees[heap].preimages(np.concatenate(u[start:start+width],axis=1))
            z.append([block[:,32*j:32*(j+1)] for j in range(width)])
        return cls(a,u,b,t,z)

    def validate(self, p):
        size = len(self.a)
        for i, levels in enumerate(self.t):
            for h, edge in enumerate(levels):
                require(np.array_equal(self.a[i] @ edge % p.q, self.b[((size+i) >> h)^1]), "incorrect public sibling map")
        for heap in range(1,2*size):
            start, _ = interval(size,heap)
            for offset,edge in enumerate(self.z[heap]):
                require(np.array_equal(self.b[heap] @ edge % p.q,self.u[start+offset]), "incorrect public message map")


class Vector:
    MAGIC = b"DSISVC01"

    def __init__(self, parameters, tables, identity):
        self.parameters, self.bases, self.identity = parameters, tables, identity
        self.width = (parameters.q.bit_length()+7)//8
        self.short_bytes = (parameters.point_bound(max(2,parameters.capacity)).bit_length()+8)//8
        self.empty_commitment = (0,)*parameters.dimension
        # All intermediate sums/deltas of bounded public short maps use exact integers.
        self.dtype = np.int64 if 8*parameters.point_bound(max(2,parameters.capacity)) < 1 << 62 else object
        self.empty_witness = np.zeros(parameters.m, dtype=self.dtype)

    @staticmethod
    def data(value):
        require(type(value) is bytes and len(value) == 32, "expected an encoded SIS byte vector")
        return np.frombuffer(value,dtype=np.uint8).astype(np.int64)

    def difference(self, old, new):
        return self.data(new)-self.data(old)

    def wire(self, c):
        return b"".join(int(v).to_bytes(self.width,"big") for v in c)

    def unit(self, body):
        require(type(body) is bytes and len(body) == self.parameters.dimension*self.width, "incorrect SIS root size")
        c = tuple(int.from_bytes(body[j:j+self.width],"big") for j in range(0,len(body),self.width))
        require(all(v < self.parameters.q for v in c), "noncanonical SIS residue")
        return c

    def witness_wire(self, v):
        return b"".join(int(i).to_bytes(self.short_bytes,"big",signed=True) for i in v)

    def short(self, wire, bound):
        n = self.short_bytes
        require(type(wire) is bytes and len(wire) == n*self.parameters.m, "incorrect short-vector size")
        v = [int.from_bytes(wire[j:j+n],"big",signed=True) for j in range(0,len(wire),n)]
        require(all(abs(x) <= bound for x in v), "SIS opening exceeds its verified norm")
        return np.array(v,dtype=self.dtype)

    def residue(self, v):
        return tuple(int(x) % self.parameters.q for x in v)

    def combine(self, left, right):
        return self.residue(x+y for x,y in zip(left,right,strict=True))

    def point(self, size, i, value):
        return self.residue(self.bases[size].u[i] @ self.data(value))

    def change(self, size, c, differences):
        for j, delta in differences:
            c = self.combine(c,self.bases[size].u[j] @ delta)
        return c

    def update_opening(self, size, index, witness, differences):
        table = self.bases[size]
        result = witness.copy()
        for j, delta in differences:
            if j != index:
                h = (index ^ j).bit_length()-1
                heap = ((size+index) >> h)^1
                start, _ = interval(size,heap)
                part = table.z[heap][j-start] @ delta.astype(self.dtype,copy=False)
                result += table.t[index][h] @ part
        return result

    def check(self, size, index, value, commitment, opening):
        require(size in self.bases and type(index) is int and 0 <= index < size, "invalid SIS coordinate")
        root = self.unit(commitment)
        proof = self.short(opening,self.parameters.point_bound(size))
        table = self.bases[size]
        require(self.residue(table.a[index] @ proof + table.u[index] @ self.data(value)) == root,
                "different SIS value")

    def write(self, path):
        p = self.parameters
        fields = [p.dimension,p.q,p.statistical_bits,p.capacity]
        if (p.gadget_bits,p.trapdoor_bits) != (1,1):
            fields.extend([p.gadget_bits,p.trapdoor_bits])
        header = caps.encode(fields)
        with path.open("xb") as f:
            f.write(self.MAGIC + pack(">I",len(header)) + header)
            for size, t in self.bases.items():
                for matrix in (*t.a,*t.u,*t.b[1:]):
                    f.write(self.wire(matrix.flat))
                for matrices in (*t.t,*t.z[1:]):
                    for matrix in matrices:
                        f.write(matrix.astype("<i4",copy=False).tobytes())

    @classmethod
    def generate(cls, parameters):
        tables = {1 << h: Matrices.generate(parameters,1 << h) for h in range(parameters.capacity.bit_length())}
        return cls(parameters,tables,None)

    @classmethod
    def read(cls, path):
        data = path.read_bytes()
        f = BytesIO(data)
        require(f.read(8) == cls.MAGIC, "wrong SIS public file")
        extent = f.read(4)
        require(len(extent) == 4, "truncated SIS public header")
        header = caps.decode(f.read(unpack(">I",extent)[0]))
        require(type(header) is list and len(header) in (4,6), "incorrect SIS public dimensions")
        p = Parameters(*header)
        w = (p.q.bit_length()+7)//8

        def matrix(rows, cols, short=False):
            length = rows*cols*(4 if short else w)
            require(length <= len(data)-f.tell(), "truncated SIS public matrix")
            raw = f.read(length)
            if short:
                result = np.frombuffer(raw,dtype="<i4")
                require((result >= -p.bound).all() and (result <= p.bound).all(), "nonshort public map")
            else:
                result = np.array([int.from_bytes(raw[j:j+w],"big") for j in range(0,length,w)],dtype=object)
                require((result < p.q).all(), "noncanonical setup entry")
            return result.reshape(rows,cols)

        tables = {}
        for h in range(p.capacity.bit_length()):
            size = 1 << h
            a = [matrix(p.dimension,p.m) for _ in range(size)]
            u = [matrix(p.dimension,32) for _ in range(size)]
            b = [None]+[matrix(p.dimension,p.m) for _ in range(2*size-1)]
            t = [[matrix(p.m,p.m,True) for _ in range(h)] for _ in range(size)]
            z = [None]+[[matrix(p.m,32,True) for _ in range(interval(size,j)[1])] for j in range(1,2*size)]
            tables[size] = Matrices(a,u,b,t,z)
        require(not f.read(1), "surplus public setup bytes")
        return cls(p,tables,sha256(data).digest())
