"""Keep short persistent native tails and replace completed prefixes with certified page tables."""

from dataclasses import dataclass

import external_prefix_caps as caps
import hash_epoch_program as jobs
import hash_epoch_tables as tab
from historical_point_vector import Pin, Suite
from packed_digit_runs import require
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Node:
    root: bytes
    left: object = None
    right: object = None
    value: Pin | None = None


def build(s, level, cells):
    layer = [Node(s.label(level,d,v),value=v) for d,v in enumerate(cells)]
    while len(layer)>1:
        layer = [Node(s.join(l.root,r.root),l,r) for l,r in zip(layer[::2],layer[1::2],strict=True)]
    return layer[0]


def materialize(node):
    stack, values = [node], []
    while stack:
        part = stack.pop()
        if part.value is not None:
            values.append(part.value)
        else:
            stack.extend((part.right,part.left))
    return values


def native(s, node, level, digit, new=None):
    walk = []
    for shift in reversed(range(s.shift)):
        right = (digit>>shift)&1
        walk.append((right,node.left if right else node.right))
        node = node.right if right else node.left
    old = node.value
    changes = Node(s.label(level,digit,new),value=new) if new is not None else None
    path = []
    for right,sibling in reversed(walk):
        path.append(sibling.root)
        if changes is not None:
            l,r = (sibling,changes) if right else (changes,sibling)
            changes = Node(s.join(l.root,r.root),l,r)
    return old,path,changes


class Page:
    def __init__(self, suite, level, index, initial, backend):
        self.s,self.level,self.index,self.backend = suite,level,index,backend
        self.stride = max(1,suite.radix//(suite.shift+1))
        self.version,self.micro_start,self.epoch_start = 0,0,0
        self.current,self.epoch_base = initial, initial
        self.hot = {0:initial}
        self.pending,self.compiled,self.links = [],[],[]
        self.base = self.base_proof = None
        self.closures = self.merged_rows = self.max_hot = 0

    def due(self):
        return self.pending and (len(self.pending) >= self.stride or self.version % self.s.radix == 0)

    def seal(self):
        if not self.due():
            return
        s, level, page, start = self.s,self.level,self.index,self.epoch_start
        if self.base is None:
            base, job = jobs.base_job(s,level,page,start,materialize(self.epoch_base))
            initial, base_proof = base.desc, self.backend.prove(*job)
            prior = base
        else:
            initial, base_proof = self.base,self.base_proof
            prior = self.compiled[start//s.radix][0]
        sparse, job = jobs.micro_job(s,level,page,start,self.micro_start,self.hot[self.micro_start].root,self.pending)
        a = self.backend.prove(*job)
        new, job = jobs.merge_job(s,level,page,prior,sparse)
        b = self.backend.prove(*job)
        history = [*self.links,(sparse.desc,new.desc,a,b)]
        params = jobs.parameters(s,level,page,start)
        cap = jobs.cap_job(params,self.backend.image,initial,[(x,y) for x,y,_,_ in history])
        children = [base_proof, *(p for _,_,u,v in history for p in (u,v))]
        certificate = self.backend.prove(*cap,children=children)
        self.compiled[start//s.radix:] = [(new,certificate)]
        self.closures += 1
        self.merged_rows += len(new.rows.rows)
        self.micro_start = self.version
        self.pending, self.hot = [],{self.version:self.current}
        if self.version % s.radix == 0:
            self.epoch_start,self.epoch_base = self.version,self.current
            self.base = self.base_proof = None
            self.links = []
        else:
            self.base,self.base_proof,self.links = initial,base_proof,history

    def advance(self, history):
        self.seal()  # A failed backend job can be retried without consuming the same native edit twice.
        for v in range(self.version+1,len(history.changes)+1):
            d, value = history.changes[v-1]
            old,path,new = native(self.s,self.current,self.level,d,value)
            require(history.heads[v] == new.root, 'native history and persistent page disagree')
            self.pending.append((d,old,value,path))
            self.current,self.hot[v],self.version = new,new,v
            self.max_hot = max(self.max_hot,len(self.pending))
            self.seal()

    def open(self, pin, digit):
        if pin.version in self.hot:
            node = self.hot[pin.version]
            require(node.root == pin.root, 'wrong uncompiled version')
            child,path,_ = native(self.s,node,self.level,digit)
            return child,[0,child.version,child.root,path]
        epoch = (pin.version-1)//self.s.radix
        require(0 <= epoch < len(self.compiled), 'unknown compiled epoch')
        data, cap = self.compiled[epoch]
        child,path = data.opening(pin,digit)
        return child,[1,data.desc.wire(),cap,path]


class ProofSuite:
    def __init__(self, suite, backend):
        require(isinstance(suite,Suite) and suite.group is None, 'hash history proof requires native binary hash pages')
        self.suite,self.backend = suite,backend

    def verify(self, pin, index, value, packet):
        s = self.suite
        require(isinstance(pin,Pin) and uint(pin.version) and uint(index) and index < s.capacity and digest(value),
                'invalid historical hash point')
        body = caps.decode(packet)
        require(type(body) is list and len(body) == 2 and body[0] in (b'MEpath01', b'MEpath02') and type(body[1]) is list
                and len(body[1]) == s.depth, 'invalid compiled native path')
        for level,entry in zip(range(s.depth,0,-1),body[1],strict=True):
            digit = (index>>((level-1)*s.shift)) % s.radix
            if pin.version == 0 and body[0] == b'MEpath01':
                require(entry is None and pin == s.defaults[level], 'wrong original empty page')
                pin = s.defaults[level-1]
                continue
            require(type(entry) is list and len(entry) == 4 and type(entry[0]) is int and entry[0] in (0,1),
                    'unknown historical hash opening')
            if entry[0] == 0:
                child = Pin(entry[1],entry[2]); tab.valid_child(level,child)
                require(pin.version or child.version == 0, 'nonempty child of an untouched page')
                require(s.local_root(digit,s.label(level,digit,child),entry[3]) == pin.root, 'different hot page')
                pin = child
            else:
                require(pin.version > 0, 'empty page cannot have a completed epoch')
                d = tab.Descriptor.parse(entry[1]); page = index>>(level*s.shift)
                require(d.start == ((pin.version-1)//s.radix)*s.radix, 'wrong native page epoch')
                params = jobs.parameters(s,level,page,d.start)
                self.backend.verify(jobs.claim(jobs.CAP,params,d,child=self.backend.image),entry[2])
                pin = tab.check_point(tab.scope(s,level,page,d.start),s.radix,level,d,pin,digit,entry[3])
        require(pin == Pin(0,value), 'wrong original hash row')


class Archive:
    def __init__(self, points, proofs):
        require(points.suite.context == proofs.suite.context,'different native hash profile')
        self.points,self.proofs = points,proofs
        self.covered = 0
        self.head = points.suite.defaults[-1]
        self.pages, self.defaults = {}, {}

    def advance(self):
        a,s = self.points,self.proofs.suite
        require(a._undo is None and self.covered <= len(a.edits), 'uncommitted or shortened hash graph')
        if self.covered:
            require(a.pages[s.depth,0].heads[self.covered] == self.head.root,'changed indexed native past')
        touched = {(level,addr>>(level*s.shift)) for addr in a.edits[self.covered:] for level in range(1,s.depth+1)}
        for level,page in sorted(touched):
            if level not in self.defaults:
                self.defaults[level] = build(s,level,s.empty_pages[level].cells)
            if (level,page) not in self.pages:
                self.pages[level,page] = Page(s,level,page,self.defaults[level],self.proofs.backend)
            self.pages[level,page].advance(a.pages[level,page])
        self.covered,self.head = len(a.edits),a.pin

    def open(self, pin, index):
        s = self.proofs.suite
        require(isinstance(pin,Pin) and uint(pin.version) and pin.version <= self.covered and uint(index) and index < s.capacity,
                'unknown original hash point')
        path = []
        for level in range(s.depth,0,-1):
            digit = (index>>((level-1)*s.shift))%s.radix
            if pin.version == 0:
                require(pin == s.defaults[level], 'incorrect empty history root')
                empty = s.empty_pages[level]
                pin = empty.cells[digit]
                path.append([0, pin.version, pin.root, empty.opening(digit)])
            else:
                page = index>>(level*s.shift)
                require((level,page) in self.pages,'unknown published page')
                pin,entry = self.pages[level,page].open(pin,digit)
                path.append(entry)
        return pin.root,caps.encode([b'MEpath02',path])
