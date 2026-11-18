"""Finite public module matrix for the short serial-bucket sweep relation."""

from hashlib import sha256
from math import isqrt
from secrets import token_bytes
from struct import Struct, pack

from balance_radix import Head
from packed_digit_runs import require
from swept_balance_radix import Layout as SweptLayout


class Matrix:
    """Negacyclic module over Z/65536 with uniform setup supplied by the caller."""
    digest_bits = 256
    mask = 65535

    @staticmethod
    def size(arity,degree,rank):
        require(type(arity) is int and 2 <= arity <= 256 and arity.bit_count() == 1 and
                type(degree) is int and degree > 0 and degree.bit_count() == 1 and
                type(rank) is int and rank > 0, "invalid public module dimensions")
        banks = (4*arity*arity+degree-1)//degree
        return banks * 257 * rank * degree * 2

    @classmethod
    def sample(cls,arity,degree,rank):
        return cls(arity,degree,rank,token_bytes(cls.size(arity,degree,rank)))

    def __init__(self,arity,degree,rank,setup):
        require(type(setup) is bytes and len(setup) == self.size(arity,degree,rank),
                "incorrect public matrix size")
        self.arity,self.degree,self.rank,self.setup = arity,degree,rank,setup
        self.word = Struct(f"<{rank*degree}H")
        self.zero = bytes(self.word.size)
        self.fingerprint = sha256(b"BRMTX001"+pack(">III",arity,degree,rank)+setup).digest()

    @property
    def norm_bound(self):
        square = (6*self.arity)**2*(self.digest_bits+1)
        return isqrt(square-1)+1

    def check(self,value):
        require(type(value) is bytes and len(value) == self.word.size,"incorrect module vector width")

    def add(self,a,b):
        return self.word.pack(*((x+y)&self.mask for x,y in zip(self.word.unpack(a),self.word.unpack(b))))

    def subtract(self,a,b):
        return self.word.pack(*((x-y)&self.mask for x,y in zip(self.word.unpack(a),self.word.unpack(b))))

    def column(self,bank,index):
        return self.word.unpack_from(self.setup,(bank*257+index)*self.word.size)

    def coordinates(self,slot,serial,message):
        require(0 <= slot < self.arity and 0 <= serial < 4*self.arity,"invalid serial bucket")
        bank,rotation = divmod(slot*4*self.arity+serial,self.degree)
        bits = sha256(b"BRSMH001"+message).digest()
        indices = [0]
        for byte,value in enumerate(bits):
            while value:
                one = value & -value
                indices.append(8*byte+one.bit_length())
                value -= one
        return bank,rotation,indices

    def token_for(self,slot,serial,message):
        bank,rotation,indices = self.coordinates(slot,serial,message)
        values = list(self.column(bank,0))
        for i in indices[1:]:
            column = self.column(bank,i)
            values = [a+b for a,b in zip(values,column)]
        rotated = []
        for row in range(self.rank):
            start = row*self.degree
            end = start+self.degree
            split = end-rotation
            rotated.extend((-a)&self.mask for a in values[split:end])
            rotated.extend(a&self.mask for a in values[start:split])
        return self.word.pack(*rotated)


class Layout(SweptLayout):
    def __init__(self,width,bits,matrix):
        require(matrix.arity == 1<<bits,"matrix does not match the directory radix")
        super().__init__(width,bits,matrix)

    def seal(self,root):
        return sha256(b"BRMSROOT"+self.group.fingerprint+pack(">HB",self.width,self.bits)
                      +self.encoded(-1,root)).digest()

    def token(self,level,slot,child):
        body = self.encoded(level,child)
        if child is None:
            serial = 0
        elif type(child) is Head:
            serial = child.count % self.modulus
        else:
            serial = child.serial
        message = pack(">HBHI",self.width,self.bits,level,slot)+body
        return self.group.token_for(slot,serial,message)

    def update_states(self,root,key,hints,new_head,added=1):
        require(added == 1,"this matrix profile emits one directory write per posting")
        return super().update_states(root,key,hints,new_head,added)
