"""Check the storage/work tradeoff of coarse auxiliary posting nodes under the same full certified roots."""

import argparse
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from check_ct_lazy_payload import real
from ct_cold_disclosure import TreeHash, visit
from ct_lazy_payload import Archive, LateTree, hidden_range
from ct_posting_gaps import dyadic_gap, raw_siblings
from ct_semantic_index import bound_leaf
from rank_page_cover import Directory


def boundary_storage():
    rng=Random(287)
    checked=max_reads=0
    for stride in (1,2,4,8,16,32,64):
        for keep_all in (False,True):
            tree=LateTree(1,2,keep_all,stride)
            reference=Directory(TreeHash,True)
            positions=[]
            raw={}
            for i in range(1,296):
                p=0 if not positions else positions[-1]+(1 if i<37 else rng.choice((1,2,7,91,551)))
                h=TreeHash.leaf(p.to_bytes(8,'big'))
                raw[p]=h
                positions.append(p)
                value=bound_leaf(p,h)
                tree.append(p,value)
                reference.append_leaf(value)
                assert tree.root()==reference.root()
                f=tree.rule.first_retained
                if f is None:
                    assert not tree.nodes and not tree.gaps
                    continue
                x,y=f//stride,i//stride
                assert len(tree.nodes)==2*(y-x)+2*x.bit_count()-y.bit_count()
                assert len(tree.gaps)==y-x
                j=rng.randrange(f,i)
                expected=sum(dyadic_gap(positions[l-1]+1,positions[l]) for l in range(max(1,f),j+1))
                assert tree.gap_at(j,positions)==expected
                target=reference.at(i)
                for l,r in ((f,i),(i-1,i),(j,rng.randint(j+1,i))):
                    reads=[]
                    def raw_digest(at):
                        reads.append(at)
                        return raw[at]
                    got=hidden_range(i,l,r-l,tree.cut(positions,raw_digest))
                    assert got==hidden_range(i,l,r-l,target.subroot)
                    assert len(reads)<=3*(stride-1)
                    max_reads=max(max_reads,len(reads))
                    checked+=1
    return dict(openings=checked,max_boundary_leaf_fetches=max_reads)


def families():
    n=1<<15
    rows=list(range(4096))+list(range(8191,n,64))
    mixed=set(rows)
    dbs=[Archive(1,2,retain_all=keep,stride=stride) for keep,stride in ((False,1),(False,16),(True,1),(True,16))]
    for p in range(n):
        keys=[b'dense']
        if p in mixed: keys.append(b'mixed')
        if p % 64==0: keys.append(b'sparse')
        if p<n//2 or p==n-1: keys.append(b'late')
        for db in dbs: db.append(p.to_bytes(4,'big'),keys)
    states=[db.publish() for db in dbs]
    assert all(s==states[0] for s in states)
    report=[]
    for db in dbs:
        summary=dict(all=db.retain_all,stride=db.stride,
                     nodes=sum(len(p.bound.nodes) for p in db.by_key.values()),
                     gap_words=sum(len(p.bound.gaps) for p in db.by_key.values()),
                     live=sum(len(p.bound.peaks) for p in db.by_key.values()))
        report.append(summary)
    for key in dbs[0].by_key:
        for lo,high in ((0,n),(5,31),(4100,8191),(4060,12020),(9000,18500),(127,129)):
            for latest in (False,True):
                # The sampling stride changes only the server's local representation.
                for before,after in [(dbs[0],dbs[1]),(dbs[2],dbs[3])]:
                    a,costs=before.query(n,key,lo,high,latest)
                    b,alternatives=after.query(n,key,lo,high,latest)
                    assert a==b and costs==alternatives
                    for mode in costs:
                        assert before.query(n,key,lo,high,latest,mode=mode)==after.query(n,key,lo,high,latest,mode=mode)
    n=(1<<7)**2
    k=1<<7
    u=n.bit_length()-1
    w=64
    assert w>2*(u+n.bit_length()) and 2*w<=k
    checked=0
    for key in range(k):
        for base in range(0,k,w):
            sibling=base^w
            ranks=list(range(sibling,sibling+u))
            ordinals=[key+j*k for j in ranks]
            native=raw_siblings(ordinals,n)
            assert native>u+n.bit_length()
            for chosen in ([ranks[0]],[ranks[-1]],ranks, ranks[1::3]):
                opaque=[]
                visit(k,[(j,j+1) for j in chosen],lambda s,z:opaque.append((s,z)),lambda _:None,lambda a,b:None)
                assert (base,w) in opaque
                checked+=1
    return dict(layouts=report,mandatory_block_examples=checked)


def online():
    rng=Random(904)
    keys=[f'key.{i}'.encode() for i in range(96)]
    online=Archive(1,2,auto_stride=True)
    full=Archive(1,2,stride=1)
    cuts={}
    for p in range((1<<15)+5):
        if p<510 and p%5==0:
            labels=keys
        elif p%17==0:
            labels=[keys[0]]
        else:
            labels=[]
        raw=p.to_bytes(4,'big')
        for db in (online,full):
            db.append(raw,labels)
        n=p+1
        if n in (8,128,512,8192,32767,32768,32773):
            assert online.publish()==full.publish()
            stride=online.stride
            expected_nodes=expected_gaps=0
            for posting in online.by_key.values():
                f=posting.bound.rule.first_retained
                if f is not None:
                    x,y=f//stride,len(posting.positions)//stride
                    expected_nodes+=2*(y-x)+2*x.bit_count()-y.bit_count()
                    expected_gaps+=y-x
            assert online.auxiliary_words()==(expected_nodes,expected_gaps)
            for _ in range(90):
                key=rng.choice(keys)
                hi=rng.randrange(n+1)
                lo=rng.randrange(hi+1)
                for latest in (True,False):
                    assert online.query(n,key,lo,hi,latest)==full.query(n,key,lo,hi,latest)
            cuts[n]=dict(stride=stride,nodes=expected_nodes,gaps=expected_gaps)
    assert online.pool.dropped_nodes>0 and online.pool.dropped_gaps>0
    return dict(cuts=cuts,discarded_nodes=online.pool.dropped_nodes,discarded_gaps=online.pool.dropped_gaps)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('host','receipt','fixture','wasm','golden'):
        p.add_argument('--'+field,type=Path)
    p.add_argument('--chain-id')
    args=p.parse_args()
    result=dict(**boundary_storage(),**families(),online=online())
    if args.receipt:
        with TemporaryDirectory() as tmp:
            result['signed_ct_reads']=real(args,Path(tmp),auto_stride=True)
    print(json.dumps(result,sort_keys=True))
