"""Bound each checked multiset discrepancy by auditing one frozen slot on every local visit."""

from dataclasses import dataclass
from hashlib import sha256
from struct import Struct, pack

from balance_radix import BalanceRadix, Head, VectorHash, wrapped_digest
from packed_digit_runs import require


class Vector16(VectorHash):
    """Arithmetic profile for bounded-norm checks, with no claim of concrete SIS hardness."""
    words = Struct("<64H")
    mask = (1 << 16)-1
    zero = bytes(words.size)


@dataclass(frozen=True, slots=True)
class Cell:
    serial: int
    balance: bytes
    residual: bytes


@dataclass(frozen=True, slots=True)
class Hints:
    children: tuple
    audit: tuple


class Layout(BalanceRadix):
    def __init__(self,width,bits,group=None):
        super().__init__(width,bits,Vector16() if group is None else group)
        self.arity = 1 << bits
        self.modulus = self.arity * 4

    def radix(self,level):
        return self.arity if level else 1 << (self.width-(self.depth-1)*self.bits)

    def check_cell(self,cell,level):
        if cell is not None:
            require(type(cell) is Cell and type(cell.serial) is int and
                    0 <= cell.serial < 4*self.radix(level), "invalid sweep serial")
            self.group.check(cell.balance)
            self.group.check(cell.residual)

    def default(self,level):
        return None

    def encoded(self,level,child):
        if child is None:
            return b"\0"
        if level+1 == self.depth:
            require(type(child) is Head,"invalid swept posting head")
            return child.encode()
        self.check_cell(child,level+1)
        return b"\x02"+pack(">Q",child.serial)+child.balance+child.residual

    def seal(self,root):
        if root is None:
            return bytes(128)
        return wrapped_digest(sha256(b"BRSROOT1"+bytes([self.bits])+self.encoded(-1,root)).digest())

    def token(self,level,slot,child):
        header = b"BRSWP001"+pack(">HBHI",self.width,self.bits,level,slot)
        return self.group.token(header+self.encoded(level,child))

    def contribution(self,level,slot,child):
        if child is None:
            return self.group.zero
        return super().contribution(level,slot,child)

    def update_states(self,root,key,hints,new_head,added=1):
        self.check_key(key)
        require(type(hints) is Hints and type(hints.audit) is tuple and type(hints.children) is tuple
                and len(hints.audit) == len(hints.children) == self.depth and type(new_head) is Head,
                "invalid swept write")
        before = (root,*hints.children)
        old_head = before[-1]
        require((old_head is None or type(old_head) is Head) and type(added) is int and added > 0 and
                new_head.count == (old_head.count if old_head is not None else 0)+added and
                new_head.last > (old_head.last if old_head is not None else 0), "posting clock mismatch")
        states = [None] * self.depth + [new_head]
        for level in reversed(range(self.depth)):
            current = before[level]
            self.check_cell(current,level)
            serial = current.serial if current is not None else 0
            arity = self.radix(level)
            phase = serial % arity
            checked = hints.audit[level]
            old_balance = current.balance if current is not None else self.group.zero
            old_residual = current.residual if current is not None else self.group.zero
            slot = self.slot(key,level)
            delta = self.difference(level,slot,before[level+1],states[level+1])
            balance = self.group.add(old_balance,delta)
            residual = self.group.subtract(old_residual,self.contribution(level,phase,checked))
            if phase == arity-1:
                require(residual == self.group.zero,"incomplete frozen radix table")
                residual = balance
            states[level] = Cell((serial+1) % (4*arity),balance,residual)
        return tuple(states)

    def open(self,root,key,tables):
        self.check_key(key)
        self.check_cell(root,0)
        require(type(tables) is tuple and len(tables) <= self.depth,"invalid swept opening")
        state = root
        for level in range(self.depth):
            if state is None:
                require(len(tables) == level,"extra swept table")
                return None
            require(level < len(tables) and type(tables[level]) is tuple,"missing swept table")
            bits = self.bits if level else self.width-(self.depth-1)*self.bits
            total, chosen, previous = self.group.zero, None, -1
            for slot, child in tables[level]:
                require(type(slot) is int and previous < slot < 1 << bits and child is not None,
                        "noncanonical swept row")
                total = self.group.add(total,self.contribution(level,slot,child))
                if slot == self.slot(key,level):
                    chosen = child
                previous = slot
            require(total == state.balance,"swept opening mismatch")
            state = chosen
        return state


@dataclass(slots=True)
class Slot:
    value: object = None
    frozen: object = None
    generation: int = -1


class Row:
    def __init__(self):
        self.generation = 0
        self.slots = {}

    def get(self,slot,frozen=False):
        entry = self.slots.get(slot)
        if entry is None:
            return None
        return entry.frozen if frozen and entry.generation == self.generation else entry.value

    def update(self,slot,value,boundary):
        if slot not in self.slots:
            self.slots[slot] = Slot()
        entry = self.slots[slot]
        if entry.generation != self.generation:
            entry.frozen, entry.generation = entry.value, self.generation
        entry.value = value
        self.generation += int(boundary)


class Directory:
    """Sparse logical reference with a lazy frozen value per occupied physical slot."""
    def __init__(self,layout):
        self.layout = layout
        self.rows = {}
        self.root = None

    def put(self,key,head,added=1):
        digits = self.layout.shifts(key)
        children, audit, before = [], [], self.root
        for level, slot in enumerate(digits):
            address = digits[:level]
            if address not in self.rows:
                self.rows[address] = Row()
            row = self.rows[address]
            audit.append(row.get((before.serial if before else 0) % self.layout.radix(level),True))
            before = row.get(slot)
            children.append(before)
        hints = Hints(tuple(children),tuple(audit))
        states = self.layout.update_states(self.root,key,hints,head,added)
        for level, slot in enumerate(digits):
            row = self.rows[digits[:level]]
            row.update(slot,states[level+1],states[level].serial % self.layout.radix(level) == 0)
        self.root = states[0]
        return hints,states

    def open(self,key):
        digits = self.layout.shifts(key)
        tables = []
        for level, slot in enumerate(digits):
            row = self.rows.get(digits[:level])
            if row is None:
                break
            tables.append(tuple(sorted((j, cell.value) for j,cell in row.slots.items())))
            if slot not in row.slots:
                break
        return tuple(tables)
