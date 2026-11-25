"""Finite lower certificate for original MMB roots, sharing all identical untagged binary gates."""

import argparse
from collections import Counter
import json

from double_mmb_proofs import Shape, children, combine, geometry
from packed_digit_runs import require


def witness(n, *, identity):
    terms, children, used, tiers = {}, [None], set(), [[] for _ in range(n.bit_length()+1)]
    hist = Counter()
    first, roots = None, []
    def pair(a,b):
        if identity and a==0:
            return b
        if (a,b) not in terms:
            terms[a,b] = len(children)
            children.append((a,b))
        return terms[a,b]
    for size in range(1,n+1):
        token, h = -size, 0
        tiers[h].append(token)
        while len(tiers[h])%2 == 0:
            token = pair(*tiers[h][-2:])
            h += 1
            tiers[h].append(token)
        bits = bin(size+1)[3:]
        root = block = start = 0
        for j,bit in enumerate(bits):
            if j and bits[j-1] == '1' and (bit=='0' or (j>=2 and bits[j-2]=='0')):
                root = pair(root,block)
                block = 0
            k = len(bits)-1-j+int(bit)
            block = pair(block,tiers[k][start>>k])
            start += 1<<k
        require(start==size,'wrong paper geometry')
        root = pair(root,block)
        before = len(used)
        visit = [root]
        while visit:
            v = visit.pop()
            if v>0 and v not in used:
                used.add(v)
                visit.extend(children[v])
        hist[len(used)-before] += 1
        if first is None and len(used)>3*size:
            first = [size,len(used)]
        roots.append(root)
    # Reconstruct reachability from scratch outside the order of publications.
    retrace = set()
    while roots:
        v = roots.pop()
        if v>0 and v not in retrace:
            retrace.add(v)
            roots.extend(children[v])
    require(retrace==used,'independent reachable gate closure differs')
    return dict(inputs=n,identity=identity,distinct_required_binary_gates=len(used),
                first_prefix_exceeding_three_per_input=first,first_appearance_histogram=hist)


def project(node, start):
    if node.start+node.size <= start:
        return None
    if node.left is None and node.start >= start:
        return Shape(node.start-start,node.size)
    a,b=children(node)
    return combine(project(a,start),project(b,start))


def repeated_lower(block=2048):
    require(block>=4 and block.bit_count()==1,'need a dyadic block')
    for multiple in (1,2,3,5):
        start=multiple*block
        for q in range(1,block-1):
            require(project(geometry(start+q),start)==geometry(q),'old-history projection differs')
    gates=witness(block-2,identity=True)['distinct_required_binary_gates']
    return dict(block=block,issued_local_prefixes=block-2,distinct_forced_per_block=gates,
                checked_block_starts=[block*i for i in (1,2,3,5)],
                required_per_input=gates/block)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('n',type=int)
    n=parser.parse_args().n
    if n<1:
        parser.error('need a positive prefix size')
    print(json.dumps(dict(prefixes=[witness(n,identity=k) for k in (False,True)],
                          disjoint_blocks=repeated_lower()),indent=2))
