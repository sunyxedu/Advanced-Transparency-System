"""Ordinary binary Patricia proofs for immutable first raw positions."""

from hashlib import sha256
from copy import copy
from struct import pack

from balance_radix import Head
import joint_binary_map as joint
from monotone_graph import Reader
from nested_binary_control import parse_cut, replace_path
from packed_digit_runs import require
from single_posting_merkle import EMPTY, Path, leaf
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
    if type(proof) is list:
        if not proof:
            path=Path(None,None,())
        else:
            require(len(proof) in (2,3) and type(proof[-1]) is bytes and len(proof[-1])%33==0
                    and len(proof[-1])<=33*256,'incorrect compact birth path')
            other=key
            if len(proof)==3:
                require(type(proof[0]) is bytes and len(proof[0])==32,'incorrect compact birth occupant')
                other=int.from_bytes(proof[0],'big')
                require(other!=key,'redundant compact birth occupant')
            data=proof[-1]
            siblings=tuple((data[i],data[i+1:i+33]) for i in range(0,len(data),33))
            path=Path(other,head(scope,other,proof[-2]),siblings)
    else:
        path=decode(scope,key,proof)
    item = path.open(root,key)
    return None if item is None else item.last-1


def compact(key,path):
    """The verifier knows the queried full key; encode integers at their actual width."""
    if path.occupant is None:
        return []
    data=b''.join(bytes([bit])+sibling for bit,sibling in path.siblings)
    prefix=[] if path.occupant==key else [path.occupant.to_bytes(32,'big')]
    return [*prefix,path.head.last-1,data]


def insert(scope, root, key, pos, proof):
    path = decode(scope,key,proof)
    require(path.occupant != key,'already registered original key')
    return replace_path(root,key,head(scope,key,pos),path)


def insert_batch(scope,root,updates,proof):
    if not updates:
        require(proof==b'','unused empty registration frontier')
        return root
    old,known=parse_cut(proof)
    require((old.digest if old else EMPTY)==root and not (known.keys() & updates.keys()),
            'different original birth root or repeated registration')
    keys=sorted(updates)
    values=[leaf(k,head(scope,k,updates[k])) for k in keys]
    return joint.merge(old,keys,values,0,len(keys)).digest


class Archive(joint.JointDirectory):
    def register(self, scope, key, pos):
        previous = self.root
        path = self.open(key)
        require(path.occupant != key,'repeated first occurrence')
        wire = encode(key,path)
        updated=copy(self)
        updated.put_batch({key:head(scope,key,pos)})
        require(insert(scope,previous,key,pos,wire) == updated.root,'different first-position map root')
        self.node=updated.node
        return wire

    def register_batch(self,scope,updates):
        if not updates:
            return b''
        previous=self.root
        updated=copy(self)
        cut=updated.put_batch({k:head(scope,k,pos) for k,pos in updates.items()})
        wire=bytearray()
        joint.encode_cut(cut,wire)
        data=bytes(wire)
        require(insert_batch(scope,previous,updates,data)==updated.root,'different native joint registration')
        self.node=updated.node
        return data
