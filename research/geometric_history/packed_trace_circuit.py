"""Checked vector gates used by the public trace compiler; each lane is one bit of a word."""

from hashlib import sha256

import cbor2
import numpy as np

from .counted_history import require


class Circuit:
    def __init__(self, grid, context=b"", *, mix_first=False):
        self.grid = grid
        require(type(context) is bytes, "invalid public circuit context")
        self.context = context
        self.mix_first = mix_first
        self.mask = (1 << grid.width)-1
        self.gates = []
        self.aux = []
        self.equalities = []
        self.known = {}
        self.rotation_select = {}
        self.public_tables = {}
        self.input_count = 0

    def _put(self, op, a=0, b=0):
        key = op,a,b
        if key in self.known:
            return self.known[key]
        i = len(self.gates)
        self.gates.append(key)
        self.known[key] = i
        if op in ("input","carry","and"):
            self.aux.append(i)
        return i

    def input(self):
        self.input_count += 1
        return self._put("input",self.input_count-1)

    def const(self, value):
        require(type(value) is int and 0 <= value <= self.mask, "public word exceeds machine width")
        return self._put("const",value)

    def xor(self, a, b):
        if a == b:
            return self.const(0)
        if self.gates[a][0] == "const" and self.gates[b][0] == "const":
            return self.const(self.gates[a][1] ^ self.gates[b][1])
        if self.gates[a][:2] == ("const",0): return b
        if self.gates[b][:2] == ("const",0): return a
        return self._put("xor",min(a,b),max(a,b))

    def bit_and(self, a, b):
        if a == b:
            return a
        if self.gates[a][0] == "const" and self.gates[b][0] == "const":
            return self.const(self.gates[a][1] & self.gates[b][1])
        for x,y in ((a,b),(b,a)):
            if self.gates[x][:2] == ("const",0): return x
            if self.gates[x][:2] == ("const",self.mask): return y
        return self._put("and",min(a,b),max(a,b))

    def equal(self, a, b):
        self.equalities.append((a,b))

    def replicate(self, a, lane):
        require(type(lane) is int and 0 <= lane < self.grid.width, "invalid lane witness")
        x,y = divmod(lane,self.grid.ny)
        return self._put("fix_y",self._put("fix_x",a,x),y)

    def xor_stride(self,a,stride):
        require(type(stride) is int and 0 < stride < self.grid.width and stride.bit_count() == 1,
                "invalid lane shuffle stride")
        return (self._put("perm_y",a,stride) if stride < self.grid.ny
                else self._put("perm_x",a,stride//self.grid.ny))

    def rotate(self, a, shift):
        nx,ny = self.grid.nx,self.grid.ny
        rows,cols = divmod(shift % self.grid.width,ny)
        mid = self._put("rot_y",a,cols) if cols else a
        low = self._put("rot_x",mid,rows) if rows else mid
        if not cols:
            return low
        high = self._put("rot_x",mid,(rows+1)%nx)
        if self.mix_first:
            difference = self.xor(low,high)
        if cols not in self.rotation_select:
            mask = sum(1 << bit for bit in range(self.grid.width) if bit%ny >= ny-cols)
            self.rotation_select[cols] = self.const(mask)
        if not self.mix_first:
            difference = self.xor(low,high)
        return self.xor(low,self.bit_and(difference,self.rotation_select[cols]))

    def shift_right(self, a, shift):
        return self.bit_and(self.rotate(a,shift),self.const(self.mask >> shift))

    def shift_left(self, a, shift):
        return self.bit_and(self.rotate(a,-shift),self.const((self.mask << shift) & self.mask))

    def add(self, a, b):
        carry = self._put("carry",min(a,b),max(a,b))
        p = self.xor(a,b)
        g = self.xor(self.bit_and(a,b),self.bit_and(p,carry))
        shifted = self.bit_and(self.rotate(g,-1),self.const(self.mask-1))
        self.equal(carry,shifted)
        return self.xor(p,carry)

    def profile(self):
        payload = [self.context,self.grid.width,self.grid.field.modulus,self.gates,self.equalities]
        return sha256(b"word-vector-circuit-v1"+cbor2.dumps(payload,canonical=True)).digest()

    def prepare_constants(self):
        pending = [i for i,(op,_,_) in enumerate(self.gates) if op == "const" and i not in self.public_tables]
        for start in range(0,len(pending),128):
            ids = pending[start:start+128]
            encoded = self.grid.words([self.gates[i][1] for i in ids])
            for j,i in enumerate(ids):
                self.public_tables[i] = encoded[:,:,j]

    def values(self, inputs):
        require(len(inputs) == self.input_count and all(type(v) is int and 0 <= v <= self.mask for v in inputs),
                "wrong original input words")
        vals = []
        nx,ny = self.grid.nx,self.grid.ny
        for op,a,b in self.gates:
            if op == "input":
                v = inputs[a]
            elif op == "const":
                v = a
            elif op == "and":
                v = vals[a] & vals[b]
            elif op == "xor":
                v = vals[a] ^ vals[b]
            elif op == "carry":
                v = ((vals[a]+vals[b]) & self.mask) ^ vals[a] ^ vals[b]
            else:
                v = 0
                for bit in range(self.grid.width):
                    x,y = divmod(bit,ny)
                    if op == "rot_x": x = (x+b)%nx
                    elif op == "rot_y": y = (y+b)%ny
                    elif op == "fix_x": x = b
                    elif op == "fix_y": y = b
                    elif op == "perm_x": x ^= b
                    elif op == "perm_y": y ^= b
                    else: raise ValueError("unknown word operation")
                    v |= ((vals[a] >> (x*ny+y)) & 1) << bit
            vals.append(v)
        return vals

    def materialize(self, vals):
        require(len(vals) == len(self.gates), "missing packed gate values")
        g = self.grid
        data = np.empty((g.q,g.q,len(vals)+len(self.aux)),dtype=np.uint8)
        for i,v in enumerate(vals):
            data[:,:,i] = g.word(v)
        for j,i in enumerate(self.aux,len(vals)):
            op,a,b = self.gates[i]
            if op != "and":
                a = b = i
            data[:,:,j] = g.product_rows(data[:,:,a],data[:,:,b])
        return data

    def test_lines(self, a, b, row, col):
        g = self.grid
        n = len(self.gates)
        require(row.shape == col.shape == (g.q,n+len(self.aux)),"missing checked line")
        g.line(col,g.nx)
        g.line(row[:,:n],g.ny)
        g.line(row[:,n:],2*g.ny-1)
        self.test_values(a,b,row[:g.ny],col[:g.nx],row[b],col[a])

    def test_values(self, a, b, row, col, point, other):
        g = self.grid
        n = len(self.gates)
        require(np.array_equal(point,other),"inconsistent crossing evaluations")
        for i,(op,u,v) in enumerate(self.gates):
            if op == "const":
                known = self.public_tables.get(i)
                expected = known[a,b] if known is not None else g.constant_at(u,a,b)
                require(point[i] == expected, "wrong constant")
            elif op == "xor":
                require(point[i] == point[u] ^ point[v], "wrong XOR")
            elif op in ("rot_x","fix_x","perm_x","rot_y","fix_y","perm_y"):
                axis, size = (col,g.nx) if op.endswith("_x") else (row,g.ny)
                if op.startswith("rot_"): src = (np.arange(size)+v)%size
                elif op.startswith("perm_"): src = np.arange(size)^v
                else: src = np.full(size,v)
                require(np.array_equal(axis[:size,i],axis[src,u]), "wrong lane routing")
        for j,i in enumerate(self.aux,n):
            op,u,v = self.gates[i]
            if op != "and":
                u = v = i
            require(np.array_equal(col[:g.nx,j],g.mul[col[:g.nx,u],col[:g.nx,v]])
                    and np.array_equal(row[:g.ny,j],row[:g.ny,i]), "wrong product or input bit")
        for u,v in self.equalities:
            require(point[u] == point[v], "unequal word connection")
