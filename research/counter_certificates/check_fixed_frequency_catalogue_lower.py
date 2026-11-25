"""Independent finite checks for entropy-sensitive ordered-catalogue histories with one height of slack."""

from collections import Counter,defaultdict
from functools import cache
from itertools import combinations,product
from math import comb


def compositions(n):
    for mask in range(1<<(n-1)):
        cuts=[0,*(i for i in range(1,n) if (mask>>(i-1))&1),n]
        yield tuple(b-a for a,b in zip(cuts,cuts[1:]))


def choose(n,k):
    return comb(n,k) if 0<=k<=n else 0


def color_word(counts, first_half):
    start=0
    merged=[]
    for count in counts:
        n=sum(start<=x<start+count for x in first_half)
        merged.extend([0]*n+[1]*(count-n))
        start+=count
    return sum(x!=y for x,y in zip(merged,merged[1:]))


def conditional_formula(counts):
    s=sum(counts)
    left=s//2
    total=comb(s,left)
    one=lambda a:choose(s-a,left-a)
    inside=sum(total-2*one(a) for a in counts)
    across=sum(total-one(a)-one(b)+2*choose(s-a-b,left-a) for a,b in zip(counts,counts[1:]))
    return inside+across


def exact_colors():
    masks=0
    for s in (2,4,6,8,10):
        lefts=list(combinations(range(s),s//2))
        for counts in compositions(s):
            observed=sum(color_word(counts,c) for c in lefts)
            assert observed==conditional_formula(counts) and 2*observed>=len(counts)*len(lefts)
            for parity in (0,1):
                assert 3*color_word(counts,range(parity,s,2))>=len(counts)
            masks+=len(lefts)
    return masks


def reverse(x,h):
    return int(f'{x:0{h}b}'[::-1],2)


def reduced(f):
    n=sum(f)
    m=1<<((n.bit_length())-1)
    leaves=[i for i,v in enumerate(f) if v==1]
    g=[v//2 for v in f]
    for k in leaves[::2]:
        g[k]=1
    left=m-sum(g)
    assert left>=0
    for k,count in enumerate(f):
        take=min(count-g[k],left)
        g[k]+=take
        left-=take
    assert sum(g)==m and all(3*b>=a for a,b in zip(f,g) if a>=2)
    return g


def target_boundaries(rows,a,b):
    mid=(a+b)//2
    seq=sorted((rows[p],p) for p in range(a,b))
    return sum((p<mid)!=(q<mid) for (_,p),(_,q) in zip(seq,seq[1:]))


def two_orders(f):
    g=reduced(f)
    ordered=[k for k,count in enumerate(g) for _ in range(count)]
    m=len(ordered)
    h=m.bit_length()-1
    pair=[[ordered[reverse(i,h)^mask] for i in range(m)] for mask in (0,m-1)]
    for j in range(1,h):
        s=1<<j
        ab=m//s
        expected=sum(min(x,ab) for x in g)
        result=transitions=0
        for x in pair:
            for a in range(0,m,2*s):
                result+=len(set(x[a:a+s]))
                transitions+=target_boundaries(x,a,a+s)
        assert result==expected and 3*transitions>=expected
        assert 3*expected>=sum(min(x,ab) for x in f)


def greedy(a,b):
    out=[]
    while a<b:
        s=1<<((b-a).bit_length()-1)
        if a:
            s=min(s,a&-a)
        out.append((a,s))
        a+=s
    return out


def maximal(a,b):
    out=[]
    for j in range((b-a).bit_length()):
        s=1<<j
        for left in range(((a+s-1)//s)*s,b-s+1,s):
            parent=(left//(2*s))*(2*s)
            if parent<a or parent+2*s>b:
                out.append((left,s))
    return sorted(out)


def append_cover(parts):
    stack=[]
    for a,w in parts:
        while stack and stack[-1]==(a-w,w) and not (a-w)%(2*w):
            stack.pop()
            a-=w
            w*=2
        stack.append((a,w))
    return stack


@cache
def possible_shape_splits(a,b):
    if b-a==1:
        return ((),)
    return tuple(((a,m,b),*l,*r) for m in range(a+1,b) for l in possible_shape_splits(a,m)
                 for r in possible_shape_splits(m,b))


def arbitrary_shapes():
    seen=0
    for s in (2,4,6,8):
        for chosen in combinations(range(s),s//2):
            colors=[i in chosen for i in range(s)]
            boundaries={i for i in range(1,s) if colors[i-1]!=colors[i]}
            for shape in possible_shape_splits(0,s):
                assert {m for a,m,b in shape}==set(range(1,s))
                mixed={m for a,m,b in shape if any(v!=colors[a] for v in colors[a:b])}
                assert boundaries<=mixed
                seen+=1
    return seen


def perfect(rows):
    if len(rows)==1:
        return rows[0]
    half=len(rows)//2
    return perfect(rows[:half]),perfect(rows[half:])


def aligned(components):
    ends=[]
    cursor=0
    for s,_ in components:
        begin=(cursor+s-1)//s*s
        ends.append(begin)
        cursor=begin+s
    def build(a,b):
        if a+1==b:
            return components[a][1]
        bit=1<<((ends[a]^ends[b-1]).bit_length()-1)
        split=next(i for i in range(a+1,b) if ends[i]&bit)
        return build(a,split),build(split,b)
    assert cursor<2*sum(s for s,_ in components)
    return build(0,len(components)),cursor


@cache
def opt(weights):
    if len(weights)==1:
        return weights[0].bit_length()-1
    return min(1+max(opt(weights[:i]),opt(weights[i:])) for i in range(1,len(weights)))


def build_interval(rows,a,b):
    positions=defaultdict(list)
    for p,k in enumerate(rows):
        positions[k].append(p)
    parts=[]
    for key,ps in sorted(positions.items()):
        low=sum(p<a for p in ps)
        high=sum(p<b for p in ps)
        for start,s in greedy(low,high):
            parts.append((s,perfect(ps[start:start+s])))
    tree,end=aligned(parts)
    return tree,end,tuple(s for s,_ in parts)


def inode(tree,visited):
    if type(tree) is int:
        return 0,[tree]
    a,asc=inode(tree[0],visited)
    b,desc=inode(tree[1],visited)
    visited.add(tree)
    return max(a,b)+1,asc+desc


def all_histories():
    cells=0
    for n in range(1,9):
        for history in product(range(3),repeat=n):
            reached=set()
            cross=0
            for h in range(1,n.bit_length()):
                s=1<<h
                for a in range(0,n-s+1,s):
                    t,end,parts=build_interval(history,a,a+s)
                    ht,leaves=inode(t,reached)
                    assert leaves==sorted(range(a,a+s),key=lambda p:(history[p],p))
                    assert ht==opt(parts)==(end-1).bit_length() and ht<=(s-1).bit_length()+1
                    cross+=target_boundaries(history,a,a+s)
                    cells+=1
            assert len(reached)>=cross
    return cells


def edge_cases():
    case=(0,1,1,1)
    t,_,p=build_interval(case,0,4)
    assert p==(1,2,1) and inode(t,set())[0]==3
    h0=(1,1,1,1,0,0,0,0)
    h1=(0,1,1,1,0,0,0,0)
    assert all(build_interval(h0,a,a+2)[0]==build_interval(h1,a,a+2)[0] for a in (4,6))
    assert build_interval(h0,4,8)[0]==((4,5),(6,7)) and build_interval(h1,4,8)[0]==((4,(5,6)),7)
    for h in range(2,11):
        s=1<<h
        old=perfect(list(range(1,s+1)))
        parts=[(w,perfect(list(range(a,a+w)))) for a,w in greedy(1,s+1)]
        new,_=aligned(parts)
        old_nodes=set();new_nodes=set()
        inode(old,old_nodes);inode(new,new_nodes)
        assert old_nodes.isdisjoint(new_nodes)


def run():
    merges=0
    for a in range(65):
        for b in range(a,65):
            assert greedy(a,b)==maximal(a,b)
            for m in range(a,b+1):
                assert append_cover(greedy(a,m)+greedy(m,b))==greedy(a,b)
                merges+=1
    vectors=0
    for n in range(2,13):
        for f in compositions(n):
            two_orders(f)
            vectors+=1
    edge_cases()
    print(dict(fixed_frequency_vectors=vectors, half_assignments_across_conditional_vectors=exact_colors(),
               checked_historical_catalogues=all_histories(),arbitrary_shape_color_pairs=arbitrary_shapes(),
               rank_intervals=65*66//2,source_cover_merges=merges))


if __name__=='__main__':
    run()
