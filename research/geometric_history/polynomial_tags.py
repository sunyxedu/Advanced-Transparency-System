"""Short routing labels from polynomial fingerprints of full fixed-width keys."""

from struct import pack

from .binary_field import BinaryField
from .counted_history import require


class PolynomialTag:
    def __init__(self,width,bits,field,point,scale):
        require(isinstance(field,BinaryField) and 1 <= bits <= field.bits <= width < 1 << 16
                and type(point) is int and 0 <= point < field.size and type(scale) is int and 0 < scale < field.size,
                "invalid public polynomial tag")
        self.width,self.bits,self.field,self.point,self.scale = width,bits,field,point,scale

    def wire(self):
        h = self.field.bits
        n = (h+7)//8
        return (pack(">HHH",self.width,self.bits,h)+self.field.modulus.to_bytes((h+8)//8,"big")
                +self.point.to_bytes(n,"big")+self.scale.to_bytes(n,"big"))

    def evaluate(self,key):
        require(type(key) is int and 0 <= key < 1 << self.width,"invalid full routing key")
        data = key.to_bytes((self.width+7)//8,"little")
        h = self.field.bits
        number = (self.width+h-1)//h
        acc = 0
        for j in reversed(range(number)):
            start,end = j*h,min((j+1)*h,self.width)
            block = int.from_bytes(data[start//8:(end+7)//8],"little")
            coeff = (block >> (start%8)) & (self.field.size-1)
            acc = self.field.mul(acc,self.point) ^ coeff
        return self.field.mul(acc,self.scale) & ((1 << self.bits)-1)
