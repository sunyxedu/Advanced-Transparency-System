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
        # Normalized subspace polynomials t_j. On an aligned half-domain t_j is constant.
        self.twiddle = []
        subspace = np.arange(self.q,dtype=np.uint8)
        for j in range(self.q.bit_length()-1):
            scale = int(subspace[1 << j])
            self.twiddle.append(self.mul[self.field.inv(scale),subspace])
            subspace = self.mul[subspace,subspace] ^ self.mul[scale,subspace]
        self.bases = {d:self.basis_at(tuple(range(d)),range(self.q)) for d in {self.nx,self.ny,2*self.ny-1}}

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
        raw = np.frombuffer(value.to_bytes((self.width+7)//8,"little"),dtype=np.uint8)
        bits = np.unpackbits(raw,bitorder="little")[:self.width].reshape(self.nx,self.ny)
        return self.extend(self.extend(bits,self.nx).T,self.ny).T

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

    def _transform(self, data, offset, inverse):
        half = len(data)//2
        if not half:
            return data
        tw = self.twiddle[half.bit_length()-1][offset]
        if inverse:
            left = self._transform(data[:half],offset,True)
            right = self._transform(data[half:],offset^half,True)
            upper = left ^ right
            return np.concatenate((left ^ self.mul[tw,upper],upper))
        left = data[:half] ^ self.mul[tw,data[half:]]
        right = left ^ data[half:]
        return np.concatenate((self._transform(left,offset,False),self._transform(right,offset^half,False)))

    def fast_extend(self, samples, bound):
        require(len(samples) == bound and bound in self.bases,"unsupported interpolation bound")
        if bound.bit_count() != 1:
            require((bound+1).bit_count() == 1,"incorrect shortened additive domain")
            # Inverting a full additive transform XORs the two high coefficients at every stage.
            # A zero leading coefficient fixes the last missing value to the XOR of the others.
            samples = np.concatenate((samples,np.bitwise_xor.reduce(samples,axis=0,keepdims=True)))
        coeffs = self._transform(samples,0,True)
        return np.concatenate([self._transform(coeffs,a,False) for a in range(0,self.q,len(coeffs))])

    def words(self, values):
        if not values:
            return np.empty((self.q,self.q,0),dtype=np.uint8)
        size = (self.width+7)//8
        require(all(type(v) is int and 0 <= v < 1 << self.width for v in values),"invalid packed words")
        raw = np.frombuffer(b"".join(v.to_bytes(size,"little") for v in values),dtype=np.uint8)
        bits = np.unpackbits(raw.reshape(len(values),size),axis=1,bitorder="little")[:,:self.width]
        native = bits.reshape(len(values),self.nx,self.ny).transpose(1,2,0)
        at_x = self.fast_extend(native,self.nx)
        return self.fast_extend(at_x.swapaxes(0,1),self.ny).swapaxes(0,1)

    def line(self, data, degree_bound):
        require(data.shape[0] == self.q and np.all(data < self.q), "invalid sampled field line")
        require(np.array_equal(self.fast_extend(data[:degree_bound],degree_bound),data), "invalid line degree")

    def constant_at(self, value, x, y):
        require(type(value) is int and 0 <= value < 1 << self.width, "invalid checked constant")
        out = 0
        while value:
            bit = value & -value
            i,j = divmod(bit.bit_length()-1,self.ny)
            out ^= int(self.mul[self.bases[self.nx][x,i],self.bases[self.ny][y,j]])
            value ^= bit
        return out
