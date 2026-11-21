"""Ordinary binary Patricia proofs for immutable first raw positions."""

from hashlib import sha256
from struct import pack

from balance_radix import Head
from monotone_graph import Reader
from nested_binary_control import replace_path
from packed_digit_runs import require
from single_posting_merkle import Directory, Path
from vindex_history import uint


def head(scope, key, first):
    require(uint(first) and first < (1<<64)-1, 'incorrect first original position')
    tag = sha256(b'BRborn01'+scope+key.to_bytes(32,'big')+pack('>Q',first)).digest()
    return Head(first+1,1,tag)


def encode(key, path):
    if path.occupant is None:
        return b'\0'
    parts = [b'\2'] if path.occupant == key else [b'\1',path.occupant.to_bytes(32,'big')]
    parts.append(pack('>QH',path.head.last-1,len(path.siblings)))
    for bit, value in path.siblings:
        parts.extend((bytes([bit]),value))
    return b''.join(parts)


def decode(scope, key, proof):
    r = Reader(proof)
    flag = r.number(1)
    if flag == 0:
        r.done()
        return Path(None,None,())
    require(flag in (1,2),'incorrect first-position map proof')
    occupant = key if flag == 2 else r.number(32)
    require(flag == 2 or key != occupant,'noncanonical first-position occupant')
    entry = head(scope,occupant,r.number(8))
    n = r.number(2)
    require(n <= 256 and len(proof)-r.at == 33*n,'incorrect first-position path length')
    siblings = tuple((r.number(1),r.take(32)) for _ in range(n))
    r.done()
    return Path(occupant,entry,siblings)


def first(scope, root, key, proof):
    item = decode(scope,key,proof).open(root,key)
    return None if item is None else item.last-1


def insert(scope, root, key, pos, proof):
    path = decode(scope,key,proof)
    require(path.occupant != key,'already registered original key')
    return replace_path(root,key,head(scope,key,pos),path)


class Archive(Directory):
    def register(self, scope, key, pos):
        previous = self.root
        path = self.open(key)
        require(path.occupant != key,'repeated first occurrence')
        wire = encode(key,path)
        self.put(key,head(scope,key,pos))
        require(insert(scope,previous,key,pos,wire) == self.root,'different first-position map root')
        return wire
