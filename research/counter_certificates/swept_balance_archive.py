"""Store branching nodes and reconstruct both sweep-time and current unary descriptors."""

from dataclasses import dataclass

from balance_radix_archive import SparseRow
from swept_balance_radix import Cell, Hints


@dataclass(slots=True)
class Edge:
    node: object
    value: object
    saved: object
    generation: int


@dataclass(slots=True)
class Node:
    key: int
    level: int
    current: object
    frozen: object
    serial: int
    children: SparseRow | None
    generation: int = 0


class Directory:
    def __init__(self,layout):
        self.layout = layout
        self.top = Node(0,0,None,None,0,SparseRow())

    @property
    def root(self):
        return self.top.current

    def _spine(self,node,start):
        """For each skipped level return its sole slot and the child's two descriptors."""
        layout = self.layout
        phase = node.serial % layout.arity
        serial_at_freeze = node.serial-phase
        current, frozen = node.current,node.frozen
        path = []
        for level in reversed(range(start,node.level)):
            slot = layout.slot(node.key,level)
            path.append((level,slot,current,frozen))
            old_balance = layout.contribution(level,slot,frozen)
            now = layout.contribution(level,slot,current)
            current = Cell(node.serial,now,old_balance if slot >= phase else layout.group.zero)
            if frozen is not None:
                frozen = Cell(serial_at_freeze,old_balance,old_balance)
        return path,current,frozen

    def _walk(self,key,full):
        layout = self.layout
        digits = layout.shifts(key)
        old, audit = [None]*layout.depth, [None]*layout.depth
        proof = []
        node = self.top
        while node.children:
            level = node.level
            if full:
                proof.append(tuple((j,edge.value) for j,edge in zip(node.children.slots,node.children.edges)))
            phase = node.serial % layout.radix(level)
            checking = node.children.get(phase)
            if checking is not None:
                audit[level] = checking.saved if checking.generation == node.generation else checking.value
            edge = node.children.get(digits[level])
            if edge is None:
                break
            old[level] = edge.value
            node = edge.node
            phase = node.serial % layout.arity
            spine,_,_ = self._spine(node,level+1)
            for i,slot,current,frozen in reversed(spine):
                if full:
                    proof.append(((slot,current),))
                if phase == slot:
                    audit[i] = frozen
                if slot != digits[i]:
                    return Hints(tuple(old),tuple(audit)),tuple(proof)
                old[i] = current
        return Hints(tuple(old),tuple(audit)),tuple(proof)

    def open(self,key):
        return self._walk(key,True)[1]

    def put(self,key,head,added=1):
        layout = self.layout
        hints,_ = self._walk(key,False)
        states = layout.update_states(self.root,key,hints,head,added)
        digits = layout.shifts(key)
        node = self.top
        while True:
            level, slot = node.level,digits[node.level]
            edge = node.children.get(slot)
            generation = node.generation
            node.current = states[level]
            node.serial = node.current.serial
            if node.serial % layout.radix(level) == 0:
                node.frozen = node.current
                node.generation += 1
            if edge is None:
                leaf = Node(key,layout.depth,head,None,1,None)
                node.children.set(slot,Edge(leaf,states[level+1],None,generation))
                break
            if edge.generation != generation:
                edge.saved,edge.generation = edge.value,generation
            child = edge.node
            diff = key ^ child.key
            split = layout.depth if not diff else layout.depth-1-(diff.bit_length()-1)//layout.bits
            if split < child.level:
                spine, prior, frozen = self._spine(child,split)
                _,old_slot,old_value,old_frozen = spine[-1]
                # The new physical node begins with the logical node's live sweep.
                row = SparseRow([(old_slot,Edge(child,old_value,old_frozen,0))])
                child = Node(child.key,split,prior,frozen,child.serial,row)
                edge.node = child
            edge.value = states[level+1]
            if child.children is None:
                child.current = head
                child.serial = (child.serial+1) % layout.modulus
                if child.serial % layout.arity == 0:
                    child.frozen = head
                break
            node = child
        return hints,states
