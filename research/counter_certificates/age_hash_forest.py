"""Authenticate mixed replacements and appends in a newest-first bijective binary forest."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from batch_hash_frontier import order
from monotone_graph import Reader
from packed_digit_runs import require
from vindex_history import digest, uint


def ranks(n):
    height = 0
    while n:
        digit = 1 if n & 1 else 2
        for _ in range(digit):
            yield height
        n = (n-digit)//2
        height += 1


def carry_prefix(n, incoming):
    count = 0
    while incoming and n:
        digit = 1 if n & 1 else 2
        total = digit+incoming
        incoming = (total-1)//2
        count += digit
        n = (n-digit)//2
    return count


@dataclass(frozen=True, slots=True)
class Node:
    value: bytes
    left: object = None
    right: object = None


@dataclass(frozen=True, slots=True)
class Link:
    height: int
    block: Node
    tail: object
    value: bytes


class Suite:
    def __init__(self, context):
        require(digest(context), 'invalid row forest context')
        self.scope = context
        self.empty = sha256(b'AFempty1'+context).digest()

    def join(self, height, left, right):
        return sha256(b'AFnode01'+self.scope+bytes([height])+left+right).digest()

    def header(self, height, block, tail):
        return sha256(b'AFlink01'+self.scope+bytes([height])+block+tail).digest()

    def root(self, count, top):
        return sha256(b'AFroot01'+self.scope+pack('>Q',count)+top).digest()

    def link(self, height, block, tail):
        return Link(height, block, tail, self.header(height,block.value,tail.value))

    def push(self, height, incoming, head):
        if isinstance(head, Link) and head.height == height and isinstance(head.tail, Link) and head.tail.height == height:
            old, new = head.tail.block, head.block
            parent = Node(self.join(height+1,old.value,new.value), old, new)
            head = self.push(height+1, parent, head.tail.tail)
        return self.link(height, incoming, head)

    def open(self, root, count, index, value, packet):
        require(uint(count) and uint(index) and index < count and digest(value), 'unknown original ordinal')
        r = Reader(packet)
        stop = count
        prefix = []
        for h in ranks(count):
            start = stop-(1<<h)
            if index >= start:
                d = index-start
                node = value
                for j in range(1,h+1):
                    sibling = r.take(32)
                    node = self.join(j,sibling,node) if d&1 else self.join(j,node,sibling)
                    d >>= 1
                top = self.header(h,node,r.take(32) if start else self.empty)
                for level, previous in reversed(prefix):
                    top = self.header(level,previous,top)
                r.done()
                require(self.root(count,top) == root, 'different original row forest')
                return
            prefix.append((h,r.take(32)))
            stop = start
        raise ValueError('incorrect original extent')

    def _batch(self, root, count, changes, additions, head, proof):
        require(uint(count) and uint(count+len(additions)) and all(map(digest,additions)), 'invalid original append')
        by_age = {}
        for index, old, new in changes:
            require(uint(index) and index < count and digest(old) and digest(new) and old != new, 'invalid original replacement')
            age = count-1-index
            require(age not in by_age, 'repeated original replacement')
            by_age[age] = (index,old,new)
        ages = order(list(by_age), max(by_age, default=0)+1)
        ordered = [by_age[age] for age in ages]
        cursor = 0
        minimum = carry_prefix(count,len(additions))
        levels, previous, updated = [], [], []
        wire = bytearray()
        reader = None if proof is None else Reader(proof)

        def opaque(node):
            if reader is not None:
                return Node(reader.take(32))
            wire.extend(node.value)
            return node

        def subtree(node, lo, height):
            nonlocal cursor
            if cursor == len(ordered) or ordered[cursor][0] < lo:
                same = opaque(node)
                return same, same
            if not height:
                index, old, new = ordered[cursor]
                require(index == lo and (reader is not None or node.value == old), 'stale or unordered original row')
                cursor += 1
                return Node(old), Node(new)
            right, rnew = subtree(None if reader else node.right, lo+(1<<(height-1)), height-1)
            left, lnew = subtree(None if reader else node.left, lo, height-1)
            a = Node(self.join(height,left.value,right.value), left, right)
            b = Node(self.join(height,lnew.value,rnew.value), lnew, rnew)
            return a,b

        stop = count
        for h in ranks(count):
            if len(levels) >= minimum and cursor == len(ordered):
                break
            start = stop-(1<<h)
            if reader is None:
                require(isinstance(head, Link) and head.height == h, 'incorrect native block rank')
            old, new = subtree(None if reader else head.block, start, h)
            previous.append(old)
            updated.append(new)
            levels.append(h)
            if reader is None:
                head = head.tail
            stop = start
        require(cursor == len(ordered), 'missing native block')
        if reader:
            head = Node(reader.take(32) if stop else self.empty)
            reader.done()
        elif stop:
            wire.extend(head.value)
        original, result = head.value, head
        for h, old, new in reversed(list(zip(levels,previous,updated,strict=True))):
            original = self.header(h,old.value,original)
            result = self.link(h,new,result)
        require(self.root(count,original) == root, 'wrong entering row forest')
        for value in additions:
            result = self.push(0,Node(value),result)
        return result, bytes(wire)

    def verify_batch(self, root, count, changes, additions, proof):
        require(type(proof) is bytes and digest(root) and uint(count), 'invalid age-forest batch proof')
        if not changes and not additions:
            require(not proof, 'extra empty-batch data')
            return root
        result, _ = self._batch(root,count,changes,additions,None,proof)
        return self.root(count+len(additions),result.value)


class Archive:
    def __init__(self, suite):
        self.suite, self.head, self.count = suite, Node(suite.empty), 0

    @property
    def root(self):
        return self.suite.root(self.count,self.head.value)

    def batch(self, changes, additions):
        if not changes and not additions:
            return b''
        head, proof = self.suite._batch(self.root,self.count,changes,additions,self.head,None)
        self.head, self.count = head, self.count+len(additions)
        return proof

    def open(self, index):
        require(uint(index) and index < self.count, 'unknown original ordinal')
        head, stop = self.head, self.count
        prefix = []
        while isinstance(head, Link):
            start = stop-(1<<head.height)
            if start <= index:
                node, siblings = head.block, []
                for bit in reversed(range(head.height)):
                    if (index-start) >> bit & 1:
                        siblings.append(node.left.value)
                        node = node.right
                    else:
                        siblings.append(node.right.value)
                        node = node.left
                tail = [head.tail.value] if start else []
                return node.value,b''.join([*prefix,*reversed(siblings),*tail])
            prefix.append(head.block.value)
            head, stop = head.tail, start
        raise ValueError('incomplete stored row forest')
