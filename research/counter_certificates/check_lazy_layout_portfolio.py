"""Check exact published term costs, authentic roots and online accounting against independent enumeration."""

from io import BytesIO
from random import Random

from balance_radix import Head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from feature_patricia_archive import Disk,verify
from lazy_layout_portfolio import Publisher
from named_prefix_patricia import Archive,Layout,LEXICAL
from term_interval_portfolio import dag_intervals,optimum,price


def terms(archive,epoch):
    active=set()
    todo=[archive.roots[epoch]]
    while todo:
        i=todo.pop()
        if not i:continue
        node=archive.nodes[i]
        if node.head is None:
            active.add(node.digest)
            todo.extend((node.left,node.right))
    return active


def lifetimes(archive):
    """Children precede parents in the actual persistent DAG. Check interval contiguity by counting usages."""
    return dag_intervals(archive.roots[1:],[(0,0,None)] +
                         [(n.left,n.right,n.digest if n.head is None else None) for n in archive.nodes[1:]])



def test():
    rng=Random(24567);cases=0
    for horizon in range(1,10):
        for trial in range(15):
            pub=[Publisher(bias=(1,1)),Publisher(bias=(1,3),eager=bool(trial%2))]
            refs=[Archive(Layout(0)),Archive(Layout(LEXICAL))]
            names=[f'prefix-{i%5}/{i}'.encode() for i in range(33)]
            seen={};truth=[{}]
            for i in range(horizon):
                edits=[]
                for name in rng.sample(names,rng.randrange(0,11)):
                    k=route(name)
                    old=seen.get(k)
                    h=Head(i+1,(old.count if old else 0)+1,TreeHash.leaf(bytes((i,trial))+name))
                    seen[k]=h
                    edits.append((name,k,h))
                truth.append(seen.copy())
                roots=[v.append(edits) for v in refs]
                for online in pub:
                    assert online.append(edits)==roots[online.mode]
            a,b=map(lifetimes,refs)
            cert=optimum(horizon,a,b)
            for i,ref in enumerate(refs):
                actual=[terms(ref,e) for e in range(1,horizon+1)]
                bank=(a,b)[i]
                for e in range(horizon):
                    assert actual[e]=={k for k,v in bank.items() if v.first<=e<=v.last}
            for online in pub:
                real=price(online.choices,a,b)
                assert real<=online.built_branches<=online.marks
                assert online.fork_lower()<=cert.cost<=real
                assert real*min(online.bias)<=sum(online.bias)*cert.cost
                if not online.eager:
                    assert real==online.built_branches
                buf=BytesIO()
                online.archive.packed(buf)
                cold=Disk(buf,8192)
                for epoch,heads in enumerate(truth):
                    for name in names[::5]:
                        assert verify(cold.layout,cold.root(epoch),name,cold.proof(epoch,name))==heads.get(route(name))
            cases+=1
    print(cases,'causal original histories with range metadata, cache budgets, all old roots and offline bounds')


if __name__=='__main__':test()
