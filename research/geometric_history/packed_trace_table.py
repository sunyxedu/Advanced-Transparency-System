"""Systematic bivariate word tables and their one-row, one-column checks."""

import numpy as np

from .binary_field import BinaryField
from .counted_history import require


class Grid:
    def __init__(self, width):
        require(type(width) is int and width >= 4 and width.bit_count() == 1, "power-of-two word width")
        self.width = width
        self.nx = 1 << ((width.bit_length()-1)//2)
        self.ny = width//self.nx
        self.q = 8*max(self.nx,self.ny)
        polynomials = {16:0x13,32:0x25,64:0x43,128:0x83,256:0x11b}
        require(self.q in polynomials, "unsupported finite field profile")
        self.field = BinaryField(polynomials[self.q])
        self.mul = np.array([[self.field.mul(a,b) for b in range(self.q)]
                             for a in range(self.q)],dtype=np.uint8)
        self.bases = {d:self.basis_at(tuple(range(d)),range(self.q)) for d in {self.nx,self.ny,2*self.ny-1}}
        self.bytes = []
        for start in range(0,width,8):
            bits = min(8,width-start)
            table = np.zeros((1 << bits,self.q,self.q),dtype=np.uint8)
            for i in range(bits):
                x,y = divmod(start+i,self.ny)
                lane = self.mul[self.bases[self.nx][:,x,None],self.bases[self.ny][None,:,y]]
                table[1 << i:2 << i] = table[:1 << i] ^ lane
            self.bytes.append(table)

    def basis_at(self, nodes, targets):
        targets = tuple(targets)
        basis = np.zeros((len(targets),len(nodes)),dtype=np.uint8)
        denom = []
        for i in nodes:
            d = 1
            for j in nodes:
                if i != j:
                    d = self.field.mul(d,i ^ j)
            denom.append(self.field.inv(d))
        for row,x in enumerate(targets):
            if x in nodes:
                basis[row,nodes.index(x)] = 1
                continue
            vanishing = 1
            for i in nodes:
                vanishing = self.field.mul(vanishing,x ^ i)
            for col,i in enumerate(nodes):
                basis[row,col] = self.field.mul(vanishing,self.field.mul(denom[col],self.field.inv(x ^ i)))
        return basis

    def word(self, value):
        require(type(value) is int and 0 <= value < 1 << self.width, "invalid packed word")
        out = np.zeros((self.q,self.q),dtype=np.uint8)
        for table in self.bytes:
            out ^= table[value & 255]
            value >>= 8
        return out

    def extend(self, samples, degree_bound):
        """Interpolate on 0,...,degree_bound-1 and evaluate the entire first array axis."""
        basis = self.bases[degree_bound]
        require(samples.shape[0] == degree_bound, "incomplete interpolating slice")
        out = np.zeros((self.q,*samples.shape[1:]),dtype=np.uint8)
        for i in range(degree_bound):
            weights = basis[:,i].reshape((self.q,)+(1,)*(samples.ndim-1))
            out ^= self.mul[weights,samples[i]]
        return out

    def product_rows(self, left, right):
        return self.extend(self.mul[left[:self.nx],right[:self.nx]],self.nx)

    def line(self, data, degree_bound):
        require(data.shape[0] == self.q and np.all(data < self.q), "invalid sampled field line")
        require(np.array_equal(self.extend(data[:degree_bound],degree_bound),data), "invalid line degree")

    def constant_at(self, value, x, y):
        require(type(value) is int and 0 <= value < 1 << self.width, "invalid checked constant")
        v = np.uint8(0)
        for table in self.bytes:
            v ^= table[value & 255,x,y]
            value >>= 8
        return int(v)
