"""Independently exhaust native disclosure costs, ambiguous completions and set-cover reductions."""

from itertools import combinations,product
import json
from random import Random

from ct_cold_disclosure import TreeHash
import finite_window_disclosure as fw
from rank_page_cover import Directory,split_size


def directory(raw):
    d=Directory(TreeHash,True)
    for b in raw:d.append_leaf(TreeHash.leaf(b))
    return d


def execute(machine,raw):
    s=machine.initial;out=[]
    for row in raw:
        s,v=machine.table[s][machine.symbol(row)];out.append(v)
    return out


def answers(machine,emitted,req):
    index={k:i for i,k in enumerate(machine.keys)}
    result=[]
    for _,a,b,key,mode in req:
        mask=1<<index[key] if key in index else 0
        ps=[p for p in range(a,b) if emitted[p]&mask]
        result.append(ps if mode=='full' else (ps[-1] if ps else None))
    return result


def raw_cost(raw,mask):
    n=len(raw)
    def step(a,w):
        if not any((mask>>i)&1 for i in range(a,a+w)):return 1 if w==n else 33
        if w==1:return 1+len(fw.varint(len(raw[a])))+len(raw[a])
        l=split_size(w)
        return 1+step(a,l)+step(a+l,w-l)
    return step(0,n) if n else 1


def supports(machine,rows,req,target):
    n=len(rows);alpha=len(machine.table[0]);good=[]
    true_classes=[machine.symbol(v) for v in rows]
    force={i for r,v in zip(req,target) for i in (v if r[-1]=='full' else ([] if v is None else [v]))}
    for mask in range(1<<n):
        if any(not (mask>>i)&1 for i in force):continue
        hidden=[i for i in range(n) if not ((mask>>i)&1)]
        valid=True
        for variants in product(range(alpha),repeat=len(hidden)):
            classes=true_classes.copy()
            for i,v in zip(hidden,variants,strict=True):classes[i]=v
            state=machine.initial;ys=[]
            for c in classes:state,v=machine.table[state][c];ys.append(v)
            if answers(machine,ys,req)!=target:valid=False;break
        if valid:good.append(mask)
    return good


def pair_machine():
    # State combines an application gate with a nuisance parity bit. Projection
    # to 'watched' preserves the gate; exact full-state synchronization is stronger.
    table=[]
    for s in range(4):
        gate,parity=divmod(s,2);row=[]
        for a in range(4):
            nxt=0 if a==0 else 1 if a==1 else gate
            row.append((2*nxt+(parity^(a&1)),(1 if gate and a==3 else 0)|(2<<parity)))
        table.append(tuple(row))
    return fw.Machine(tuple(table),0,(b'watched',b'parity0',b'parity1'),'third-from-end')


def brute():
    rng=Random(15004);examples=masks=0
    for n in range(7):
        for trial in range(10):
            size=rng.choice((2,3))
            table=tuple(tuple((rng.randrange(size),rng.randrange(4)) for _ in range(2)) for s in range(size))
            machine=fw.Machine(table,0,(b'x',b'y'),'first')
            rows=[bytes([rng.randrange(2)])+rng.randbytes(rng.choice((1,4,48,72))) for i in range(n)]
            req=[(n,a,b,rng.choice((b'x',b'y',b'absent')),rng.choice(('full','latest')))
                 for a,b in (sorted((rng.randrange(n+1),rng.randrange(n+1))) for _ in range(3))]
            truth=answers(machine,execute(machine,rows),req);src=directory(rows).at(n)
            packet,stat=fw.make(src,rows,machine,req,truth)
            result,run=fw.read(src.root,n,machine,req,truth,packet)
            valid=supports(machine,rows,req,truth)
            assert len(packet)==min(raw_cost(rows,s) for s in valid)
            assert sum(1<<i for i in stat['opened']) in valid
            assert [p for batch in result for p,_ in batch]==[p for r,v in zip(req,truth)
                    for p in (v if r[-1]=='full' else [] if v is None else [v])]
            # The raw cost of the selected mask equals that of its unique minimal
            # RFC contour, including the whole-root opaque opcode.
            assert len(packet)==raw_cost(rows,sum(1<<i for i in run['opened']))
            examples+=1;masks+=len(valid)
    return examples,masks


def cover_machine(universe,sets):
    """Polynomial explicit, fixed initial state and no trusted entering state."""
    m=len(sets);selectors=m+1;end=selectors+m;n=end+1;safe=universe
    alphabet=universe+1
    def state(t,e):return t*(universe+1)+e
    table=[]
    for t in range(n+1):
        for e in range(universe+1):
            row=[]
            for a in range(alphabet):
                nxt=e;out=0
                if t<selectors:
                    if a:nxt=a-1
                elif t<end:
                    if a==1 and e!=safe and e in sets[t-selectors]:nxt=safe
                elif t==end:out=int(e!=safe)
                row.append((state(min(t+1,n),nxt),out))
            table.append(tuple(row))
    machine=fw.Machine(tuple(table),state(0,safe),(b'forbidden',),'octets-mod-alphabet')
    # Different high-entropy-looking identities need not give identical
    # native digests when the classifier agrees. Uniform long byte width
    # makes minimizing disclosed records lexicographically dominant.
    width=80*n
    rng=Random(8127)
    rows=[]
    for i in range(n):
        target=int(selectors<=i<end)
        val=rng.getrandbits(8*width-1)
        rows.append((val-val%alphabet+target).to_bytes(width,'big'))
    req=[(n,end,n,b'forbidden','full')]
    return machine,rows,req,selectors


def set_cover():
    rng=Random(665);cases=0
    for u in (2,3,4):
        for _ in range(8):
            family=[{e for e in range(u) if rng.randrange(2)} for _ in range(5)]
            if set.union(*family)!=set(range(u)):family.append(set(range(u)))
            opt=next(k for k in range(len(family)+1) if any(set().union(*subset)==set(range(u))
                     for subset in combinations(family,k)))
            m,rows,queries,selectors=cover_machine(u,family)
            src=directory(rows).at(len(rows));truth=[[]]
            proof,p=fw.make(src,rows,m,queries,truth)
            _,stats=fw.read(src.root,len(rows),m,queries,truth,proof)
            cover=[i-selectors for i in stats['opened']]
            assert len(cover)==opt and all(0<=i<len(family) for i in cover)
            assert set().union(*(family[i] for i in cover))==set(range(u))
            cases+=1
    return cases


def equivalent_root_limit():
    m=pair_machine()
    def raw(a):return b'x'+bytes([a])+b'yz'
    a=[raw(0),raw(2)];b=[raw(1),raw(2)]
    requested=[(2,0,2,b'watched','full')]
    assert answers(m,execute(m,a),requested)==answers(m,execute(m,b),requested)==[[]]
    assert execute(m,a)!=execute(m,b) and directory(a).at(2).root!=directory(b).at(2).root
    return True


if __name__=='__main__':
    n,m=brute()
    print(json.dumps(dict(exhaustive_histories=n,decisive_masks=m,set_cover_cases=set_cover(),
                          loss_of_other_native_information=equivalent_root_limit()),sort_keys=True))
