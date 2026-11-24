"""Check withheld rightmost catalogues, fresh owner operands and the large-branch encoding."""

from functools import cache
from itertools import pairwise, product
from random import Random

from native_archive_orbit import reverse_bits


@cache
def shapes(n):
    if n==1:
        return ((),)
    out = []
    for mask in range(1, 1 << (n-1)):
        cuts = [0, *(i+1 for i in range(n-1) if mask >> i & 1), n]
        out.extend(product(*(shapes(b-a) for a,b in pairwise(cuts))))
    return tuple(out)


def hierarchy(shape):
    nodes = {}
    def visit(t,a):
        if not t:
            nodes[a,a+1] = []
            return a+1
        end, kids = a, []
        for child in t:
            stop = visit(child,end)
            kids.append((end,stop))
            end = stop
        nodes[a,end] = kids
        return end
    return nodes,visit(shape,0)


def operand_sets(order, a, b, target):
    # A nonempty symbolic subtree is identified by exactly its true records.
    items = sorted(order[a:b])
    answers = set()
    while len(items)>1:
        bit = 1 << ((items[0]^items[-1]).bit_length()-1)
        if target // (2*bit) != items[0] // (2*bit):
            break
        left = [x for x in items if not x & bit]
        right = [x for x in items if x & bit]
        other, items = (left,right) if target & bit else (right,left)
        answers.add(tuple(other))
    return answers


def test(shape,cutoff,public):
    nodes,n = hierarchy(shape)
    h = (n-1).bit_length()
    order = [2*reverse_bits(t,h) for t in range(n)]
    seen = {}
    for x in range(n):
        current, path, ids, tracked = (0,n), [], [], [True]
        lookup = 0
        while nodes[current]:
            kids = nodes[current]
            i = next(i for i,(a,b) in enumerate(kids) if a<=x<b)
            for a,b in kids[:i]:
                lookup += 1+len(operand_sets(order,a,b,1))
            path.append(current)
            ids.append(i)
            tracked.append(i<len(kids)-1)
            current = kids[i]
        path.append(current)

        known, smaller, work, verified = set(), 0, 0, 0
        for v,yes in reversed(list(zip(path,tracked))):
            if not yes:
                continue
            a,b = v
            values = operand_sets(order,a,b,order[x])
            fresh = len(values-known)
            delta = b-a-smaller
            if smaller:
                assert fresh >= max(1,delta.bit_length()-4)
            else:
                assert 1+fresh >= max(1,delta.bit_length()-4)
            if public(v):
                verified += 1
            else:
                work += max(1,fresh)
            smaller = b-a
            known.update(values)

        branches, nonlast, skipped, run, encoding = [], [], 0, 0, []
        endnode = 0
        for j,(v,i) in enumerate(zip(path,ids)):
            kids = nodes[v]
            large = [z for z,(a,b) in enumerate(kids) if b-a >= cutoff]
            if i not in large:
                endnode = j
                break
            if len(large)<2:
                continue
            branches.append(j)
            rank = large.index(i)
            skipped += rank
            if i == len(kids)-1:
                run += 1
            else:
                nonlast.append(j)
                encoding.append((run,rank))
                run = 0
        threshold = max(1,cutoff.bit_length()-4)
        markers = []
        for first,second in pairwise(branches):
            if first in nonlast:
                marker = max(k for k in range(first+1,second+1) if tracked[k])
                markers.append(marker)
        assert len(set(markers)) == len(markers) >= len(nonlast)-1
        assert len(nonlast) <= 1+work//threshold+verified
        assert skipped*threshold <= lookup
        assert len(path)-1 <= lookup+work+verified
        terminal = path[endnode+1]
        gap = endnode-(branches[-1]+1 if branches else 0)
        code = tuple(encoding),run,gap,ids[endnode]
        assert seen.setdefault(code,terminal)==terminal
    return n


def varied(n,rng):
    if n==1:
        return ()
    splits = sorted(rng.sample(range(1,n),rng.randrange(1,min(6,n))))
    return tuple(varied(b-a,rng) for a,b in pairwise([0,*splits,n]))


if __name__ == '__main__':
    total = 0
    for sh in shapes(8):
        total += test(sh,3,lambda v: False)
    rng = Random(805116)
    for n in (16,32,64,128):
        for _ in range(8):
            total += test(varied(n,rng),max(3,int(n**0.5)),lambda v: (v[0]+2*v[1])%11==0)
    print(dict(complete_eight_leaf_hierarchies=len(shapes(8)), tested_leaf_paths=total))
