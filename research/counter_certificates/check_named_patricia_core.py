"""Check canonical named Patricia shape, immutable updates and rejects independently of the online patch code."""

from hashlib import sha256
from itertools import permutations
from random import Random

from balance_radix import Head
from ct_balance_log import route
from named_prefix_patricia import Archive, Layout, LEXICAL, verify
import single_posting_merkle as native


def static(layout, entries):
    ordered = sorted((layout.address(k,route(k)),native.leaf(route(k),head).digest) for k,head in entries.items())
    if not ordered: return native.EMPTY
    value = None; stack = []; previous = None
    for at,digest in ordered:
        if previous is not None:
            cut = layout.bits-(at^previous).bit_length()
            while stack and stack[-1][0]>cut:
                bit, old = stack.pop(); value=layout.fork(bit,old,value)
            assert not stack or cut>stack[-1][0]
            stack.append((cut,value))
        value=digest; previous=at
    while stack:
        bit, old=stack.pop();value=layout.fork(bit,old,value)
    return value


def core():
    keys=(b'a',b'a/',b'a/z',b'forty-four-long-characters-of-shared-prefix');rng=Random(20261123);checks=0
    for p in (0,4,16,32,LEXICAL):
        layout=Layout(p)
        for perm in permutations(keys):
            groups=[[a] for a in perm]+[list(perm),[perm[0],perm[2]],[]]; arc=Archive(layout); seen={}
            for e,chunk in enumerate(groups,1):
                before=arc.root(e-1); edits=[]
                for name in chunk:
                    prior=seen.get(name); value=Head(e,prior.count+1 if prior else 1,sha256(name+bytes([e])).digest())
                    seen[name]=value;edits.append((name,route(name),value))
                rng.shuffle(edits); root=arc.append(edits);assert root==static(layout,seen) and before==arc.root(e-1)
                for name in (*keys,b'a//',b'unknown'):
                    proof=arc.proof(e,name);assert verify(layout,root,name,proof)==seen.get(name);checks+=1
                if len(seen)>1:
                    present=next(iter(seen)); valid=arc.proof(e,present)
                    for invalid in (valid[:-2],valid+b'x',valid[:-1]+bytes([valid[-1]^1]),b'\0'):
                        try:verify(layout,root,present,invalid)
                        except ValueError:continue
                        raise AssertionError('changed old cut accepted')
            try:arc.append([(b'wrong-preimage',route(b'fresh-id'),Head(200,1,bytes(32)))])
            except ValueError:pass
            else:raise AssertionError('false source name accepted')
            assert len(arc.roots)==len(groups)+1
    # Prefixes can induce an original-name chain deeper than the default Python recursion limit.
    layout=Layout(LEXICAL);long=Archive(layout);chain={b'a'*length:Head(1,1,bytes(32)) for length in range(1,1025)}
    root=long.append([(k,route(k),h) for k,h in chain.items()]);assert root==static(layout,chain)
    path=long.proof(1,b'a'*1024);assert int.from_bytes(path[81:83],'big')==1023
    assert verify(layout,root,b'a'*1024,path)==chain[b'a'*1024]
    return checks


if __name__=='__main__':print(core())
