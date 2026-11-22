"""Check a two-layout direct range construction by matching complementary Hamming weights in order."""

from bisect import bisect_left
from hashlib import sha256
import json
from struct import pack

from pascal_range_index import capacity,exact_height


def difference_row(a,b):
    """Allison–Dix bit row; bit j records an increment in the LCS length for the first j+1 target symbols."""
    m=(len(b)+7)//8
    masks={v:bytearray(m) for v in set(b)}
    for j,v in enumerate(b):
        masks[v][j//8]|=1<<(j%8)
    masks={v:int.from_bytes(bits,'little') for v,bits in masks.items()}
    row=0
    for v in a:
        x=row|masks.get(v,0)
        row=x & ~(x-((row<<1)|1))
    return row


def prefix_scores(a,b):
    bits=difference_row(a,b).to_bytes((len(b)+7)//8,'little')
    out=[0]
    for i in range(len(b)):
        out.append(out[-1]+((bits[i//8]>>(i%8))&1))
    return out


def matching(h):
    a=bytes(i.bit_count() for i in range(1<<h))
    b=bytes(h-v for v in a)
    pairs=[]
    def trace(i,end,j,stop):
        if i==end or j==stop:
            return
        if i+1==end:
            k=b.find(a[i:i+1],j,stop)
            if k!=-1:
                pairs.append((i,k))
            return
        if j+1==stop:
            k=a.find(b[j:j+1],i,end)
            if k!=-1:
                pairs.append((k,j))
            return
        mid=(i+end)//2
        left=prefix_scores(a[i:mid],b[j:stop])
        right=prefix_scores(a[mid:end][::-1],b[j:stop][::-1])
        width=stop-j
        k=j+max(range(width+1),key=lambda x:(left[x]+right[width-x],-abs(2*x-width)))
        trace(i,mid,j,k)
        trace(mid,end,k,stop)
    trace(0,len(a),0,len(b))
    assert len(pairs)==difference_row(a,b).bit_count()
    assert all(i.bit_count()+j.bit_count()==h for i,j in pairs)
    assert all(a<c and b<d for (a,b),(c,d) in zip(pairs,pairs[1:]))
    return pairs


def directions(words):
    out=[]
    def visit(a,e,l,r):
        if e==a+1:
            out.append((l,r))
        else:
            bit=(words[a]^words[e-1]).bit_length()-1
            cut=((words[a]>>bit)+1)<<bit
            k=bisect_left(words,cut,a,e)
            visit(a,k,l+1,r)
            visit(k,e,l,r+1)
    visit(0,len(words),0,0)
    return out


def worst_pair(pairs,h):
    a,b=zip(*pairs)
    x,y=directions(a),directions(b)
    prior={}
    worst=(-1,0,0)
    for j,((al,ar),(bl,br)) in enumerate(zip(x,y,strict=True)):
        if ar not in prior or br>prior[ar][0]:
            prior[ar]=br,j
        for r,(s,i) in prior.items():
            worst=max(worst,(min(r+al,s+bl),i,j))
    if len(pairs)<=300:
        direct=max(min(x[i][1]+x[j][0],y[i][1]+y[j][0]) for j in range(len(pairs)) for i in range(j+1))
        assert direct==worst[0]
    assert worst[0]<=h
    return worst


if __name__=='__main__':
    results=[]
    for h in range(1,17):
        pair=matching(h)
        chosen=list(pair)
        worst=worst_pair(pair,h)
        report=dict(h=h,matched_leaves=len(pair),one_tree_capacity=capacity(h,h,h),worst=worst,
                    ordered_pair_sha256=sha256(b''.join(pack('>II',x,y) for x,y in pair)).hexdigest())
        if len(chosen)>=18170:
            sample=[chosen[i*len(chosen)//18170] for i in range(18170)]
            report['trimmed_18170']=dict(worst=worst_pair(sample,h),single_optimum=exact_height(18170))
        results.append(report)
    print(json.dumps(results,sort_keys=True))
