"""Compare greedy first-exposure depth with all ordered local certificates and canonical mixed digits."""

from itertools import combinations, product

from laminar_rank_marks import BitReader, Bits, Codec


def lowest_depth(tokens):
    """Shortest distinguishing subsequence for each prefix. The empty prefix is the source."""
    n = len(tokens)
    base = 1 << n.bit_length()
    tree = [n+1] * (2*base)
    def put(i,x):
        i += base
        tree[i] = x
        while i>1:
            i //= 2
            tree[i] = min(tree[2*i],tree[2*i+1])
    def best(a,b):
        a += base; b += base
        result = n+1
        while a<b:
            if a & 1:
                result=min(result,tree[a]);a+=1
            if b & 1:
                b-=1;result=min(result,tree[b])
            a//=2;b//=2
        return result
    prev = {};depth=[0];put(0,0)
    for i,token in enumerate(tokens,1):
        d=1+best(prev.get(token,0),i)
        depth.append(d);put(i,d);prev[token]=i
    return depth


def brute(tokens):
    seen, result = {()}, [0]
    for t in range(1,len(tokens)+1):
        new = {tuple(tokens[i] for i in ids) for length in range(t+1) for ids in combinations(range(t),length)}
        result.append(min(map(len,new-seen)))
        seen=new
    return result


def checked():
    tested=0
    for n in range(1,8):
        for seq in product(('','0','11'),repeat=n):
            assert lowest_depth(seq)==brute(seq)
            tested+=1
    actual={}
    for scheme in ('absolute','sample','mixed'):
        codec=Codec(scheme)
        tokens=[]
        for j in range(1,32769):
            b=Bits();codec.put(b,j)
            tokens.append(codec.get(BitReader(b.wire())))
        depth=lowest_depth(tokens)
        assert all(d==len(codec.witness(i)) for i,d in enumerate(depth))
        actual[scheme]={'events':len(tokens),'worst':max(depth),'first_worst':depth.index(max(depth))}
    return dict(all_short_mark_sequences=tested,minimum_disclosure=actual)


if __name__=='__main__':
    print(checked())
