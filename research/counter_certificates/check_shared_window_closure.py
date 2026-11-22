"""An exact exhaustive oracle for menus with overlapping original payloads."""

from itertools import product
from json import dumps
from random import Random

import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as compact
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
import shared_window_assets as assets
from shared_window_closure import Option,exact


def cases():
    rng = Random(221128)
    trials = states = branching = 0
    for _ in range(1800):
        k,r = rng.randrange(1,6),rng.randrange(1,8)
        prices = {j:rng.randrange(20) for j in range(r)}
        menus = [[Option(rng.randrange(21),frozenset(j for j in prices if rng.randrange(3)==0),i)
                  for i in range(rng.randrange(1,5))] for _ in range(k)]
        def cost(selected):
            return sum(e.price for e in selected)+sum(prices[x] for x in set().union(*(e.objects for e in selected)))
        optimum = min(cost(p) for p in product(*menus))
        value,selected,metrics=exact(menus,prices)
        assert value == optimum == cost([m[i] for i,m in zip(selected,menus,strict=True)])
        trials += 1
        states += metrics["closures"]
        branching += bool(metrics["branches"])
    # Every edge can pay one of its two endpoint original bodies. A triangle needs two.
    graph = [[Option(0,frozenset({a}),0),Option(0,frozenset({b}),1)] for a,b in ((0,1),(1,2),(2,0))]
    assert exact(graph,{i:1 for i in range(3)})[0]==2
    return trials,states,branching


def graph_menu(vertices,edges):
    """Each edge really is a key of its two endpoint records, with genuine left/right range proofs."""
    incident=[[] for _ in range(vertices)]
    names=[]
    for a,b in edges:
        k=f"edge-{a}-{b}".encode()
        names.append(k)
        incident[a].append(k)
        incident[b].append(k)
    rows,labels=[],[]
    for i,edges_at_vertex in enumerate(incident):
        body=dumps([i,[e.decode() for e in edges_at_vertex]],separators=(",",":")).encode()
        require_padding=16384-len(body)
        assert require_padding>0
        rows.extend((body+b" "*require_padding,b"gap"))
        labels.extend((edges_at_vertex,[]))
    trie=Directory(TreeHash,True)
    for v in rows:
        trie.append_leaf(TreeHash.leaf(v))
    system=service.Archive(4,bytes(32),raw_view=(trie,rows))
    m, source=manifest.make(bytes(32),0,rows,labels)
    system.ingest(m,source,m.statement())
    menus=[]
    import external_prefix_caps as caps
    for (a,b),k in zip(edges,names,strict=True):
        choices=[]
        for lo,hi,p in ((2*a,2*a+2,2*a),(2*a+1,2*b+1,2*b)):
            packet=compact.encode(system,len(rows),k,lo,hi,False)
            got=compact.read(system.p,4,system.state,len(rows),system.state.raw,k,lo,hi,False,packet)
            assert got==((p,rows[p]),) and not any(2*a+1<=i<2*a+2 for i,_ in got)
            choices.append([[0,lo,hi,False,caps.decode(packet)]])
        menus.append(choices)
    objects,options,_,_=assets.object_options(menus)
    prices={i:8+len(v) for i,v in enumerate(objects)}
    value,selection,_=exact(options,prices)
    recovered={edges[i][j] for i,j in enumerate(selection)}
    optimum=min(sum(bits) for bits in product((0,1),repeat=vertices) if all(bits[a] or bits[b] for a,b in edges))
    assert len(recovered)==optimum and all(a in recovered or b in recovered for a,b in edges)
    assert sum(len(rows[2*i]) for i in recovered)<=value
    return vertices,len(edges),optimum


if __name__=="__main__":
    print(cases(),graph_menu(3,[(0,1),(1,2),(0,2)]),
          graph_menu(5,[(0,1),(1,2),(2,3),(3,4),(0,4),(1,4)]))
