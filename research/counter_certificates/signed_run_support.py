"""Short certificates of C=Z^P for preprocessed RSA range exponents, in signed quadratic residues."""

from hashlib import shake_256
from struct import pack

import external_prefix_caps as caps
from packed_digit_runs import require
from static_rsa_vector import StaticVector


def jacobi(x, n):
    require(n > 1 and n % 2 == 1, "invalid Jacobi modulus")
    x %= n
    sign = 1
    while x:
        zeros = (x & -x).bit_length()-1
        if zeros % 2 and n % 8 in (3,5):
            sign = -sign
        x >>= zeros
        if x % 4 == n % 4 == 3:
            sign = -sign
        x, n = n % x, x
    return sign if n == 1 else 0


class SignedVector(StaticVector):
    """The authenticated setup also promises a product of distinct safe Blum primes."""

    def __init__(self, modulus, base, primes):
        require(modulus % 4 == 1 and 1 < base <= modulus//2 and jacobi(base, modulus) == 1, "invalid signed setup")
        super().__init__(modulus, base, primes)
        self.identity = caps.hashed(b"signed-cf-v1", self.identity)

    def normalize(self, x):
        x %= self.modulus
        return min(x, self.modulus-x)

    def unit(self, body):
        require(type(body) is bytes and len(body) == self.width, "incorrect signed group encoding")
        x = int.from_bytes(body, "big")
        require(0 < x <= self.modulus//2 and jacobi(x, self.modulus) == 1, "not a canonical signed quadratic residue")
        return x


def probable_prime(candidate, tag, counter, bits):
    for prime in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if candidate % prime == 0:
            return False
    odd = candidate-1
    s = (odd & -odd).bit_length()-1
    odd >>= s
    for trial in range((bits+1)//2 + 4):
        data = shake_256(b"PS-mr-01"+tag+pack(">II",counter,trial)).digest(2*((bits+7)//8))
        base = 2 + int.from_bytes(data, "big") % (candidate-3)
        value = pow(base, odd, candidate)
        if value in (1, candidate-1):
            continue
        for _ in range(1, s):
            value = value*value % candidate
            if value == candidate-1:
                break
        else:
            return False
    return True


def challenge(tag, bits):
    require(type(bits) is int and 64 <= bits <= 512, "unsupported support challenge")
    for counter in range(4*bits*bits):
        raw = shake_256(b"PS-candidate-01"+tag+pack(">I",counter)).digest((bits+7)//8)
        value = (int.from_bytes(raw, "big") % (1 << (bits-1))) | (1 << (bits-1)) | 1
        if probable_prime(value, tag, counter, bits):
            return value
    return 3


def statement(p, rank, group, start, width, b, c, z):
    return caps.frame(b"PS-range-v1", (p.context, pack(">BQQQH",rank,group,start,width,p.support_bits),
                                     p.backend.wire(b), p.backend.wire(c), p.backend.wire(z)))


class SupportJob:
    """Two q-step passes over the actual messages. All online exponents have bounded width."""

    def __init__(self, p, rank, group, start, width, get_value):
        self.p, self.rank, self.group, self.start, self.width = p, rank, group, start, width
        size = p.degree(rank)
        self.b = p.backend.outside[size][(size+start)//width]
        self.get_value = get_value
        self.pairs = [(p.backend.base, 1), (self.b, 1)]
        self.position = 0
        self.prime = None
        self.rp, self.ra = 1, 0
        self.z = self.c = self.receipt = None

    def step(self):
        require(self.receipt is None, "support receipt already complete")
        be = self.p.backend
        i = self.start + self.position % self.width
        e, m = be.primes[i], int.from_bytes(self.get_value(i), "big")
        if self.prime is None:
            self.pairs = [(pow(u,e,be.modulus), pow(v,e,be.modulus)*pow(u,m,be.modulus) % be.modulus)
                          for u,v in self.pairs]
            self.position += 1
            if self.position == self.width:
                self.z, self.c = (be.normalize(v) for _,v in self.pairs)
                tag = statement(self.p,self.rank,self.group,self.start,self.width,self.b,self.c,self.z)
                self.prime = challenge(tag,self.p.support_bits)
                self.pairs = [(1,1), (1,1)]
            return
        d_p, r_p = divmod(self.rp*e, self.prime)
        d_a, r_a = divmod(self.ra*e+self.rp*m, self.prime)
        updated = []
        for base,(u,v) in zip((be.base,self.b),self.pairs,strict=True):
            new_u = pow(u,e,be.modulus)*pow(base,d_p,be.modulus) % be.modulus
            new_v = pow(v,e,be.modulus)*pow(u,m,be.modulus)*pow(base,d_a,be.modulus) % be.modulus
            updated.append((new_u,new_v))
        self.rp, self.ra, self.pairs = r_p, r_a, updated
        self.position += 1
        if self.position == 2*self.width:
            self.receipt = (be.wire(self.z), *(be.wire(v) for _,v in updated),
                            r_a.to_bytes((self.p.support_bits+7)//8, "big"))


def check(p, rank, group, span, commitment, receipt):
    be, size = p.backend, p.degree(rank)
    c = be.unit(commitment)
    if span.height == 0:
        require(type(receipt) is list and len(receipt) == 1 and type(receipt[0]) is bytes and len(receipt[0]) == 32,
                "invalid singleton support")
        value = int.from_bytes(receipt[0], "big")
        require(be.normalize(pow(be.bases[size][span.start],value,be.modulus)) == c, "incorrect singleton support")
        return be.normalize(pow(be.base,value,be.modulus))
    require(type(receipt) is list and len(receipt) == 4 and type(receipt[3]) is bytes and
            len(receipt[3]) == (p.support_bits+7)//8, "invalid range support")
    z, u, v = map(be.unit, receipt[:3])
    base = be.outside[size][(size+span.start)//span.width]
    l = challenge(statement(p,rank,group,span.start,span.width,base,c,z),p.support_bits)
    r = int.from_bytes(receipt[3], "big")
    require(r < l and z == be.normalize(pow(u,l,be.modulus)*pow(be.base,r,be.modulus)) and
            c == be.normalize(pow(v,l,be.modulus)*pow(base,r,be.modulus)), "incorrect supported range power")
    return z
