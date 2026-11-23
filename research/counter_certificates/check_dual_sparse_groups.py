"""Exercise general non-forced original group geometry, independent of the dense real CT/Go fixtures."""

from ct_cold_disclosure import TreeHash
from dual_issuer_selective import native_heads,shape_data
import nested_postings as np
import nested_terminal as terminal


def check():
    rows={b'A':((0,2,5,7),),b'B':((0,1,2,3),(6,7)),b'C':()};keys=sorted(rows)
    leaves={p:TreeHash.leaf(bytes([p])) for p in range(8)};material={};want=[]
    for k in keys:
        roots=[];end=terminal.Frontier()
        for group in rows[k]:
            state=np.Group()
            for p in group:state.append(np.Node.single(p,leaves[p]))
            node=state.root();roots.append(node);end.append_leaf(node.ref)
        material[k]=roots;want.append(end.root)
    geo,g,_=shape_data(material,keys,8);_,read,_=shape_data(None,keys,8,geo)
    values=sorted({p for groups in rows.values() for G in groups for p in G});checks=0
    for mask in range(1<<len(values)):
        goals={p for j,p in enumerate(values) if mask>>j&1};known={p:leaves[p] for p in goals}
        proof,end,stats=native_heads(g,known,goals);_,after,stats2=native_heads(read,known,goals,proof)
        assert end==want==after and stats==stats2
        if goals:
            p=min(goals);bad={**known,p:bytes(32)}
            _,incorrect,_=native_heads(read,bad,goals,proof);assert incorrect!=want
        checks+=1
    print(checks,'general source/occurrence subsets and false-body rejections')


if __name__=='__main__':check()
