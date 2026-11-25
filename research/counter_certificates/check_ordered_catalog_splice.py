"""Certify merge optimality against independent tree enumeration and distinguish full-history layouts."""

from functools import cache
from hashlib import sha256
from itertools import combinations, product

from catalog_splice_epoch import publish, verify
from catalog_splice_height import cheapest,try_refine_height
from ordered_catalog_receipt import digest, merge_packet, query_packet, verify_merge, verify_query
from ordered_catalog_splice import assemble, balanced, coarsest, leaf, parent
from packed_digit_runs import require


def shapes(leaves):
    if len(leaves) == 1:
        yield leaves[0]
        return
    for k in range(1,len(leaves)):
        for a,b in product(shapes(leaves[:k]),shapes(leaves[k:])):
            yield parent(a,b)


def cuts(tree):
    yield [tree]
    if tree.left is not None:
        for a,b in product(cuts(tree.left),cuts(tree.right)):
            yield a+b


@cache
def minheight(heights):
    if len(heights) == 1:
        return heights[0]
    return 1+min(max(minheight(heights[:k]),minheight(heights[k:])) for k in range(1,len(heights)))


def exhaustive():
    forests = comparisons = 0
    for n in range(2,7):
        ls = [leaf(bytes([97+i//2]),i,sha256(bytes([i])).digest()) for i in range(n)]
        for k in range(1,n):
            for ids in combinations(range(n),k):
                a = [v for i,v in enumerate(ls) if i in ids]
                b = [v for i,v in enumerate(ls) if i not in ids]
                for left,right in product(shapes(a),shapes(b)):
                    best = [n+1]*n
                    for x,y in product(cuts(left),cuts(right)):
                        order = sorted(x+y,key=lambda v:v.head.lo)
                        if any(a.head.hi >= b.head.lo for a,b in zip(order,order[1:])):
                            continue
                        h = minheight(tuple(v.head.height for v in order))
                        require(assemble(order).head.height == h, 'nonminimal alphabetic splice height')
                        for j in range(h,n):
                            best[j] = min(best[j],len(order))
                        comparisons += 1
                    for h in range((n-1).bit_length(),n):
                        pieces = cheapest(left,right,h)
                        base = coarsest(left,right)
                        extra = best[h]-len(base)
                        limited = try_refine_height(base,h,extra)
                        require(limited is not None and len(limited) == best[h],'fixed-budget solver missed a feasible optimum')
                        if extra:
                            require(try_refine_height(base,h,extra-1) is None,'lower split budget accepted')
                        root = assemble([v for _,v in pieces])
                        receipt = merge_packet(left,right,pieces)
                        new,count = verify_merge([digest(left),digest(right)],receipt,result=digest(root),height=h)
                        require(count == best[h] and new == digest(root), 'cut does not meet independent constrained optimum')
                    forests += 1
    return forests,comparisons


def three_runs(h):
    groups = [[i] for i in range(1 << h)]
    while len(groups) > 1:
        groups = [b[:1]+a+b[1:] for a,b in zip(groups[::2],groups[1::2],strict=True)]
    order = [None]*len(groups[0])
    for rank,position in enumerate(groups[0]):
        order[position] = rank.to_bytes(8,'big')
    return order


def two_names(h):
    """At grid boundary qL the cumulative low-name count is qL/2 + v2(q)."""
    n = 1 << h
    block = 1 << (4*h-1).bit_length()
    require(block <= n, 'two-name witness needs more temporal levels')
    keys = []
    zeros = 0
    for q in range(1,n//block+1):
        goal = q*block//2+(q&-q).bit_length()-1
        count = goal-zeros
        require(block//4 <= count <= 3*block//4, 'insufficient room for authentic occurrences')
        keys.extend([b'a']*count)
        keys.extend([b'b']*(block-count))
        zeros = goal
    return keys,block


def aligned_family(h):
    keys,block = two_names(h)
    n = len(keys)
    counts = [0]
    for k in keys:
        counts.append(counts[-1]+int(k == b'a'))
    levels = (n//block).bit_length()-1
    certified = {}
    w = 2
    while w <= min(block//16,levels):
        windows = set()
        for q in range(n//block):
            first,last = q*block,(q+1)*block
            low = counts[last]-counts[first]
            require(keys[first+low] == b'b', 'malformed two-name branch')
            for r in range(w):
                if q >> r & 1:
                    continue
                a = (q >> r << r)*block
                b = a+(block << r)
                for p in range(first+low,last-w+1):
                    rank = p-counts[p]-a+counts[b]
                    if not rank%w:
                        require((p-counts[p]+r)%w == 0 and rank+w <= b-a and p not in windows,
                                'unproved aligned proper node or repeated witness')
                        windows.add(p)
        require(len(windows) >= n//16, 'too few distinct genuine one-key width-w windows')
        certified[w] = len(windows)
        w *= 2
    return certified


def shifted_single(k):
    m = 1 << k
    ls = [leaf(b'x',i,sha256(str(i).encode()).digest()) for i in range(2*m)]
    a,b = balanced(ls[1:m+1]),balanced(ls[:1]+ls[m+1:])
    small,slack = cheapest(a,b,k+1),cheapest(a,b,k+2)
    require(len(small) == m+k+1 and len(slack) == k+2, 'wrong height-one separation')


def atomic():
    ls = [leaf(k,i,sha256(str(i).encode()).digest()) for i,k in enumerate(three_runs(6))]
    old,_,_ = publish([],ls[:31])
    pins = [digest(v) for v in old]
    roots,wire,work = publish(old,ls[31:47])
    want = [digest(v) for v in roots]
    require(verify(31,pins,ls[31:47],wire,claimed=want)[1] == work['joins'], 'wrong batch transaction')
    k = ls[28].head.lo[0]
    for latest in (False,True):
        for low in (0,28,29):
            encoded = query_packet(roots,k,low,47,latest=latest)
            hits = verify_query(want,k,low,47,encoded,latest=latest)
            require(hits == ([(28,ls[28].head.body)] if low <= 28 else []), 'wrong native temporal result')
    bad_leaf = leaf(b'forged',40,ls[40].head.body)
    changed = [*ls[31:40],bad_leaf,*ls[41:47]]
    for delta,receipt,target in ((changed,wire,want),(ls[31:47],wire[:-1],want),
                                 (ls[31:47],wire,[*want[:-1],bytes(32)])):
        try:
            verify(31,pins,delta,receipt,claimed=target)
        except (ValueError,IndexError):
            pass
        else:
            raise ValueError('unrelated old material or new root accepted')


if __name__ == '__main__':
    print('exhaustive',exhaustive(),flush=True)
    for k in range(1,11):
        shifted_single(k)
    atomic()
    print('two-name native windows', {h:aligned_family(h) for h in (10,12,14,16)},flush=True)
