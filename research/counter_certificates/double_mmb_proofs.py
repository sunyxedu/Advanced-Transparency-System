"""Digest-checked original MMB membership, prefix and old-membership refresh for the bare profile."""

from dataclasses import dataclass
from Crypto.Hash import keccak

from packed_digit_runs import require


def keccak256(value):
    return keccak.new(digest_bits=256,data=value).digest()


@dataclass(frozen=True, slots=True)
class Shape:
    start: int
    size: int
    left: object = None
    right: object = None


def combine(a, b):
    if a is None:
        return b
    require(a.start+a.size == b.start, 'discontinuous original leaf coordinates')
    if a.left is None and b.left is None and a.size == b.size:
        return Shape(a.start,a.size+b.size)
    return Shape(a.start,a.size+b.size,a,b)


def children(node):
    if node.left is not None:
        return node.left,node.right
    require(node.size > 1, 'the original bare leaf has no child')
    half = node.size//2
    return Shape(node.start,half),Shape(node.start+half,half)


def geometry(n):
    require(type(n) is int and n >= 1,'nonempty MMB required')
    bits = bin(n+1)[3:]
    range_root = belt = None
    first = 0
    for j,bit in enumerate(bits):
        split = j and bits[j-1]=='1' and (bit=='0' or (j >= 2 and bits[j-2]=='0'))
        if split:
            belt,range_root = combine(belt,range_root),None
        width = 1 << (len(bits)-1-j+int(bit))
        range_root = combine(range_root,Shape(first,width))
        first += width
    require(first == n,'wrong original MMB mountain total')
    return combine(belt,range_root)


def path(n, index):
    require(0 <= index < n, 'item not present at the requested original head')
    node = geometry(n)
    branches = []
    while node.size > 1:
        a,b = children(node)
        if index < b.start:
            branches.append((node,b,False))
            node = a
        else:
            branches.append((node,a,True))
            node = b
    branches.reverse()
    return branches


class Bank:
    def __init__(self, inputs, *, prepared_atoms=False):
        self.atoms = list(inputs) if prepared_atoms else [keccak256(b'\0'+v) for v in inputs]
        self.words = {}
        self.calls = 0

    def word(self,node):
        if node.size == 1:
            return self.atoms[node.start]
        if node not in self.words:
            a,b = children(node)
            self.words[node] = keccak256(self.word(a)+self.word(b))
            self.calls += 1
        return self.words[node]

    def membership(self,n,index):
        return b''.join(self.word(sibling) for _,sibling,_ in path(n,index))

    def increment(self,m,n):
        if m==n:
            return b''
        old,added = prefix_plan(m,n)
        return b''.join(self.word(node) for node in (*old,*added))


def unpack(packet):
    require(type(packet) is bytes and len(packet)%32 == 0,'invalid native digest tape')
    return tuple(packet[p:p+32] for p in range(0,len(packet),32))


def membership(pin,n,index,atom,packet):
    require(len(pin)==len(atom)==32,'invalid native value')
    cache_words = {Shape(index,1):atom}
    current = atom
    trail, words = path(n,index), unpack(packet)
    require(len(trail)==len(words),'incomplete old membership path')
    for (node,sibling,left), word in zip(trail,words,strict=True):
        cache_words[sibling] = word
        current = keccak256(word+current if left else current+word)
        cache_words[node] = current
    require(current==pin,'old native membership failed')
    return cache_words


def refresh(bank,old_pin,m,n,index,old_packet):
    seen = membership(old_pin,m,index,bank.atoms[index],old_packet)
    return b''.join(bank.word(sib) for _,sib,_ in path(n,index) if sib not in seen)


def verify_refresh(old_pin,new_pin,m,n,index,atom,old_packet,delta):
    require(m<=n,'backwards resynchronization')
    seen = membership(old_pin,m,index,atom,old_packet)
    sent = iter(unpack(delta))
    words = []
    for _,sib,_ in path(n,index):
        if sib in seen:
            words.append(seen[sib])
        else:
            word = next(sent,None)
            require(word is not None,'missing refreshed operand')
            words.append(word)
    require(next(sent,None) is None,'superfluous refreshed operand')
    new_packet = b''.join(words)
    membership(new_pin,n,index,atom,new_packet)
    return new_packet


def old_subtree(v, wanted):
    while v.start <= wanted.start and wanted.start+wanted.size <= v.start+v.size:
        if v.size == wanted.size:
            return v == wanted
        a,b = children(v)
        v = a if wanted.start < b.start else b
    return False


def prefix_plan(m,n):
    require(0 < m <= n, 'invalid pair of nonempty historical heads')
    old_root,new_root = geometry(m),geometry(n)
    common = []
    pending = [old_root]
    while pending:
        v = pending.pop()
        if old_subtree(new_root,v):
            common.append(v)
        else:
            a,b = children(v)
            pending.extend((b,a))
    shared = set(common)
    fresh = []
    pending = [new_root]
    while pending:
        v = pending.pop()
        if v in shared:
            continue
        if v.start >= m:
            fresh.append(v)
        else:
            a,b = children(v)
            pending.extend((b,a))
    return common, fresh


def verify_increment(old_pin,new_pin,m,n,packet):
    require(len(old_pin)==len(new_pin)==32,'invalid issued commitment')
    if m==n:
        require(m>0 and old_pin==new_pin and packet==b'', 'different states at a repeated date')
        return True
    common, fresh = prefix_plan(m,n)
    terms = [*common,*fresh]
    words = unpack(packet)
    require(len(terms)==len(words),'incorrect historical prefix cut length')
    table = dict(zip(terms,words,strict=True))
    def fold(v):
        if v not in table:
            a,b = children(v)
            table[v] = keccak256(fold(a)+fold(b))
        return table[v]
    require(old_pin==fold(geometry(m)) and new_pin==fold(geometry(n)), 'incompatible original prefix roots')
    return True
