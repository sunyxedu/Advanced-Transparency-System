"""Project historic digest syndromes onto precisely the absent operands of a native multiproof."""

from functools import lru_cache

import numpy as np

from packed_digit_runs import require
from striped_erasure16 import inverse,mul,tables


@lru_cache(maxsize=1)
def _vectors():
    exp,log=tables()
    return np.asarray(exp,dtype=np.uint16),np.asarray(log,dtype=np.int32)


def multiply(a,b):
    exp,log=_vectors()
    return np.where((a==0)|(b==0),np.uint16(0),exp[log[a]+log[b]])


def reciprocals(v):
    exp,log=_vectors()
    require(np.all(v!=0),'singular interpolation coordinates')
    return exp[65535-log[v]]


def _matrix(words):
    require(all(type(w) is bytes and len(w)==32 for w in words),'incorrect native hash width')
    return np.frombuffer(b''.join(words),dtype='<u2').reshape((len(words),16))


def _word(v):
    return np.asarray(v,dtype='<u2').tobytes()


def linear(coeff,labels):
    """One vector-field combination over sixteen 16-bit limbs of a 32-byte digest."""
    if not len(coeff):
        return bytes(32)
    if np.all(coeff==1):
        return _word(np.bitwise_xor.reduce(labels,axis=0))
    return _word(np.bitwise_xor.reduce(multiply(coeff[:,None],labels),axis=0))


def moments(indices,words,count):
    require(type(count) is int and 0<=count<=65536 and len(words)==len(indices)
            and all(0<=i<65536 for i in indices),'incorrect native moment request')
    labels=_matrix(words)
    pts=np.asarray(indices,dtype=np.uint16)
    powers=np.ones(len(indices),dtype=np.uint16)
    values=[]
    for i in range(count):
        values.append(linear(powers,labels))
        if i+1<count:
            powers=multiply(powers,pts)
    return values


def xor(a,b):
    return (int.from_bytes(a,'little')^int.from_bytes(b,'little')).to_bytes(32,'little')


def _geometry(size,unknown,wanted):
    require(0<size<=65536 and all(0<=x<size for x in unknown) and all(a<b for a,b in zip(unknown,unknown[1:]))
            and len(set(wanted))==len(wanted) and set(wanted).issubset(unknown),'invalid erasure set or native side operands')


def _vanishing(unknown):
    g=np.array([1],dtype=np.uint16)
    for e in unknown:
        new=np.zeros(len(g)+1,dtype=np.uint16)
        new[1:]=g
        new[:-1]^=multiply(g,np.uint16(e))
        g=new
    return g.tolist()


def _normal(unknown,i):
    product=1
    for x in unknown:
        if x!=i:
            product=mul(product,x^i)
    return inverse(product)


def project(size,unknown,wanted,sums):
    """The sender uses the public coordinates and stored moments, without hashing old subtrees."""
    _geometry(size,unknown,wanted)
    r=len(unknown)
    require(len(sums)>=r,'missing historical moments')
    if not wanted:
        return []
    if r==1:
        require(type(sums[0]) is bytes and len(sums[0])==32,'incorrect level check word')
        return [sums[0]]
    g=_vanishing(unknown)
    labels=_matrix(sums[:r])
    result=[]
    for i in wanted:
        q=[0]*r
        q[-1]=g[-1]
        for k in reversed(range(1,r)):
            q[k-1]=g[k]^mul(i,q[k])
        coeff=multiply(np.asarray(q,dtype=np.uint16),np.uint16(_normal(unknown,i)))
        result.append(linear(coeff,labels))
    return result


def restore(size,occupied,unknown,wanted,symbols):
    """The receiver already holds the occupied authentic operands computed at the previous proof stage."""
    _geometry(size,unknown,wanted)
    require(len(wanted)==len(symbols) and len(occupied)+len(unknown)==size
            and set(occupied).isdisjoint(unknown) and all(0<=i<size for i in occupied)
            and all(type(v) is bytes and len(v)==32 for v in symbols),'incomplete occupied or coded level')
    if not wanted:
        return {}
    coords=np.fromiter(occupied,dtype=np.uint16)
    labels=_matrix(occupied.values())
    if len(unknown)==1:
        known=linear(np.ones(len(coords),dtype=np.uint16),labels)
        return {wanted[0]:xor(symbols[0],known)}
    g=np.ones(len(coords),dtype=np.uint16)
    for x in unknown:
        g=multiply(g,coords^x)
    answer={}
    for i,y in zip(wanted,symbols,strict=True):
        coeff=multiply(multiply(g,reciprocals(coords^i)),np.uint16(_normal(unknown,i)))
        answer[i]=xor(y,linear(coeff,labels))
    return answer
