"""Exhaust independent small native-cover word costs, sparse semantic refinements and a forty-level raw range."""

import nested_postings as np
from carry_group_payload import forced,prove,read,preview_positions
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory,split_size


def best(sets):
    out={}
    for k,w in sets:out[k]=min(w,out.get(k,w))
    return out


def combine(a,b):
    return best((m|n,x+y) for m,x in a.items() for n,y in b.items())


def brute(groups,U,raw):
    public={(p[0],p[-1],len(p)) for p in groups if forced(p[0],p[-1],len(p))}
    def prices(p,top,geometry,original):
        n=len(p);is_forced=forced(p[0],p[-1],n)
        known=top or (not original and is_forced and (p[0],p[-1],n) in public)
        mask=1<<p[0] if n==1 and p[0] in U else None
        options=[] if geometry and not is_forced else [(0,0 if known else 1)]
        if n==1:
            if mask is not None:options.append((mask,0))
        else:
            k=split_size(n)
            options.extend(combine(prices(p[:k],False,geometry,original),prices(p[k:],False,geometry,original)).items())
        return best(options)
    menu={0:0}
    for p in groups:menu=combine(menu,prices(p,True,True,False))
    if raw:menu=combine(menu,prices(tuple(range(8)),True,False,True))
    return menu[sum(1<<p for p in U)]


class M(dict):pass


def main():
    source={1:(0,2,5,7),2:(0,1,2,3),3:(7,),4:(4,6)};by={};mat=M();leaves={p:TreeHash.leaf(bytes([p])) for p in range(8)}
    raw=Directory(TreeHash,True)
    for p in range(8):raw.append_leaf(leaves[p])
    mat.raw_subroot=raw.at(8).subroot
    for key,positions in source.items():
        node=np.Group()
        for p in positions:node.append(np.Node.single(p,leaves[p]))
        root=node.root();mat[key,1]=root;by[key]=[(1,root.ref)]
    verified=0
    for mask in range(256):
        U={p for p in range(8) if mask>>p&1}
        for raw_enabled in (False,True):
            cells=((0,8,raw.at(8).root),) if raw_enabled else ()
            wire,stats=prove(by,source,mat,U,raw_cells=cells)
            rebuilt,actual=read(dict(reversed(tuple(by.items()))),source,U,leaves,wire,raw_cells=cells)
            assert actual==stats and rebuilt==source and stats['exact_ownership']
            assert preview_positions(by,source,wire)==(source,stats['metadata_bytes'])
            assert stats['sibling_words']==brute(list(source.values()),U,raw_enabled),(U,stats)
            if U:
                z=min(U);bad={**leaves,z:bytes(32)}
                try:read(by,source,U,bad,wire,raw_cells=cells)
                except ValueError:pass
                else:raise AssertionError('accepted a substitution at a mandatory original body')
            verified+=1
    # Known nested original roots may be offered in any order; their sibling hashes compose.
    nested=((0,8,raw.at(8).root),(0,4,raw.at(8).subroot(0,4)),(4,4,raw.at(8).subroot(4,4)),
            (6,2,raw.at(8).subroot(6,2)),(7,1,raw.at(8).subroot(7,1)))
    for p in range(8):
        w,s=prove({},[],mat,{p},raw_cells=nested)
        _,stats=read({},[],{p},{p:leaves[p]},w,raw_cells=tuple(reversed(nested)))
        assert s==stats
    assert s['sibling_words']==0
    # Make a sparse truly canonical original RFC interval with predictable, equal contents.
    heights=[TreeHash.leaf(b'large virtual interval')]
    for _ in range(40):heights.append(TreeHash.join(heights[-1],heights[-1]))
    mat=M();mat.raw_subroot=lambda a,n:heights[n.bit_length()-1]
    U={371};cells=((0,1<<40,heights[-1]),);w,s=prove({},[],mat,U,raw_cells=cells)
    _,check=read({},[],U,{371:heights[0]},w,raw_cells=cells)
    assert check==s and s['sibling_words']==40 and s['closure_variables']==81
    for badwire in (b'',w[1:],w+b'x'):
        try:read({},[],U,{371:heights[0]},badwire,raw_cells=cells)
        except ValueError:pass
        else:raise AssertionError('accepted invalid sparse RFC witness')
    print(verified,'exhaustive native ownership optima; a 2**40-leaf source uses 81 local planning states')


if __name__=='__main__':main()
