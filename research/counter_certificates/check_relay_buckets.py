"""Independently check box richness and containment over complete point-induced rectangle families."""

from itertools import combinations, permutations
from random import Random

from relay_bucket_plan import OUTPUT, at_depth, boxes, build, chain


def verify(ranks,width):
    b=boxes(ranks,width)
    n=len(ranks)
    for lx,rx,ly,ry in b:
        assert 0<=lx<=rx<n and 0<=ly<=ry<n
        assert sum(ly<=ranks[x]<=ry for x in range(lx,rx+1))>=width
    # Start with exact y-spans of candidate boxes inside the current x query.
    # A suffix on y-low and prefix on y-high cover every pair of possible bounds.
    threshold=8*width-7
    tested=0
    for xlo in range(n):
        counts=[0]*n
        within=[x for x in b if x[0]>=xlo]
        for xhi in range(xlo,n):
            counts[ranks[xhi]]+=1
            if xhi-xlo+1<threshold:
                continue
            size_prefix=[0]
            for c in counts:
                size_prefix.append(size_prefix[-1]+c)
            smallest=[n]*n
            for _,right,low,high in within:
                if right<=xhi:
                    smallest[low]=min(smallest[low],high)
            for ylo in range(n-2,-1,-1):
                smallest[ylo]=min(smallest[ylo],smallest[ylo+1])
            for ylo in range(n):
                for yhi in range(ylo,n):
                    if size_prefix[yhi+1]-size_prefix[ylo]>=threshold:
                        assert smallest[ylo]<=yhi,(ranks,width,(xlo,xhi,ylo,yhi),b)
                        tested+=1
    return tested


def containment():
    rng=Random(91457)
    checked=0
    for n in range(1,7):
        for r in permutations(range(n)):
            checked+=verify(r,1)
    for n in (9,12,19,27,37):
        for r in [list(range(n)),list(range(n-1,-1,-1)),*[rng.sample(range(n),n) for _ in range(6)]]:
            for w in range(2,(n+7)//8+1):
                checked+=verify(r,w)
    for bad in (([0,0],1),([-1],1),([0,1],3)):
        try:
            boxes(*bad)
        except ValueError:
            pass
        else:
            raise AssertionError('malformed permutation or width accepted')
    return checked


def rectangle_dp(rectangles):
    ordered=sorted(rectangles,key=lambda b:(b[1],b[0],b[3],b[2]))
    best=0
    for down in (False,True):
        lengths=[]
        for j,(x,z,y,h) in enumerate(ordered):
            val=max((lengths[i] for i,(a,b,c,d) in enumerate(ordered[:j]) if b<x and
                     (c>h if down else d<y)),default=0)+1
            lengths.append(val)
            best=max(best,val)
    return best


def exact_width(ranks,k):
    if k>len(ranks):
        return 0
    for w in range(len(ranks)//k,0,-1):
        for selected in combinations(range(len(ranks)),k*w):
            blocks=[tuple(ranks[x] for x in selected[i:i+w]) for i in range(0,len(selected),w)]
            if (all(max(a)<min(b) for a,b in zip(blocks,blocks[1:])) or
                    all(min(a)>max(b) for a,b in zip(blocks,blocks[1:]))):
                return w
    return 0


def check_chains():
    rng=Random(2555)
    tested=0
    nonmonotone=[13,10,19,14,15,17,5,22,7,4,11,25,24,20,0,8,23,3,21,16,6,26,18,1,12,9,2]
    assert [len(chain(nonmonotone,w)[2]) for w in (3,4)]==[2,3]
    for n in range(1,12):
        for _ in range(12):
            r=rng.sample(range(n),n)
            for w in range(1,n+1):
                _,points,path,stats=chain(r,w)
                assert len(points)==w*stats['depth'] and len(path)==rectangle_dp(boxes(r,w))
            for k in range(1,n+1):
                got=at_depth(r,k)
                optimum=exact_width(r,k)
                assert (got is None)==(optimum==0)
                if got is not None:
                    assert (optimum+7)//8<=got[0]<=optimum
                tested+=1
    # Here k complete blocks of size 24 are certified by their value intervals; n bounds the optimum.
    n=192
    for k in (1,2,4,8):
        r=[]
        for start in range(0,n,n//k):
            block=list(range(start,start+n//k))
            rng.shuffle(block)
            r.extend(block)
        width,result=at_depth(r,k)
        assert (n//k+7)//8<=width<=n//k and len(result[2])>=k
    return tested


def benchmark(use_corpus,rounds):
    from hashlib import sha256
    import json
    from pathlib import Path
    from statistics import median
    from time import perf_counter
    import relay_rectangle_plan as reference

    rng=Random(11136)
    if use_corpus:
        from ct_balance_log import route
        import external_prefix_caps as caps
        from scaled_go_direct_source import original
        _,_,_,_,raw,_,_=original()
        directory=Path('tmp/go-scaled-direct-2026-11-22')
        encoded=(directory/'native-labels.cbor').read_bytes()
        approved=json.loads((directory/'source.json').read_bytes())
        assert sha256(encoded).hexdigest()==approved['labels_digest'] and len(raw)==approved['records']
        events=[(route(key),key,p) for p,names in enumerate(caps.decode(encoded)) for key in sorted(set(names))]
        ranks=[0]*len(events)
        for rank,i in enumerate(sorted(range(len(events)),key=events.__getitem__)):
            ranks[i]=rank
        assert len(ranks)==18170
    else:
        ranks=rng.sample(range(18170),18170)
    if not reference.PLACE.is_file():
        reference.build()
    n=len(ranks)
    results={}
    for w in (1,2,8,32,128,512,2048):
        methods={'buckets':lambda:chain(ranks,w),'dyadic-dense':lambda:reference.chain(ranks,w,1),
                 'dyadic-stride':lambda:reference.chain(ranks,w,w)}
        row={key:[] for key in methods}
        stats={}
        for j in range(rounds):
            names=list(methods)
            names=names[j%3:]+names[:j%3]
            for key in names:
                tic=perf_counter()
                direction,chosen,rectangles,meta=methods[key]()
                row[key].append(perf_counter()-tic)
                assert len(chosen)==w*len(rectangles) and chosen==sorted(set(chosen))
                stats[key]=dict(meta)
        for key in methods:
            stats[key]['seconds']=median(row[key])
        results[w]=stats
    depth={}
    for k in (2,8,32,64,128,256):
        start=perf_counter()
        found=at_depth(ranks,k)
        elapsed=perf_counter()-start
        if found is None:
            depth[k]=dict(width=0,seconds=elapsed)
        else:
            width,(falling,indices,witness,stats)=found
            depth[k]=dict(width=width,actual_depth=stats['depth'],direction=int(falling),seconds=elapsed)
            assert len(indices)>=k*width
    out=dict(n=n,source='go49152' if use_corpus else 'random-11136',rounds=rounds,width=results,refined=depth)
    OUTPUT.mkdir(parents=True,exist_ok=True)
    (OUTPUT/(out['source']+'.json')).write_text(json.dumps(out,indent=2)+'\n')
    print(json.dumps(out,sort_keys=True),flush=True)


if __name__=='__main__':
    import argparse
    import json
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',nargs='?',choices=['small','random','go'],default='small')
    p.add_argument('--build',action='store_true')
    p.add_argument('--rounds',type=int,default=3)
    args=p.parse_args()
    if args.rounds<1:
        p.error('rounds must be positive')
    if args.build:
        build()
    if args.case=='small':
        results=dict(rich_rectangles=containment(),depth_optima=check_chains())
        OUTPUT.mkdir(parents=True,exist_ok=True)
        (OUTPUT/'checks.json').write_text(json.dumps(results)+'\n')
        print(results,flush=True)
    else:
        benchmark(args.case=='go',args.rounds)
