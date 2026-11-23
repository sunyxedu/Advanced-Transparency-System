"""Validate all 16 occupancy masks, unproved skipped-bit attacks and native historical guard witness regimes."""

from hashlib import sha256
from pathlib import Path
import json

from balance_radix import Head
from ct_balance_log import route
import external_prefix_caps as caps
from feature_patricia_archive import Tests,verify as point_verify
import predicate_swap_certificate as check
import predicate_swap_prover as make
import single_posting_merkle as native


ROOT=Path('tmp/predicate-swap-2026-11-23')


def hashed(t,ls):
    arc=native.Directory();named={}
    for a in ls:arc.put(a.key,a.head);named[a.key]=a.name
    return make.original(t,arc.node,named)


def sample(t,mask,count=4,*,literal=False):
    sets=[[] for _ in range(4)];i=0
    while any(mask&(1<<k) and len(values)<count for k,values in enumerate(sets)):
        for front in (b'A',b'a'):
            name=front+str(i).encode();k=route(name);x,y=k>>255,(k>>254)&1
            if literal and (front==b'a')!=bool(x):continue
            pos=2*x+y
            if mask&(1<<pos) and len(sets[pos])<count:
                sets[pos].append(make.atom(k,Head(i+1,1,sha256(name).digest()),name))
        i+=1
    return [hashed(t,v) if v else None for v in sets]


def rejected(fn):
    try:fn()
    except ValueError:return True
    raise AssertionError('accepted an unproved predicate or modified root')


def balanced_row():
    t=Tests(8);p,q=t.B,t.B+1;items={};i=0
    while len(items)<64:
        name=f'actual-balanced-row-{i}'.encode();k=route(name);i+=1
        if k>>254==2:items.setdefault(k>>248,make.atom(k,Head(i,1,sha256(name).digest()),name))
    cells=sample(t,3,1);cells[2]=hashed(t,items.values());root=make.rearrange(t,p,q,cells,False)
    assert cells[2].shortest==6
    out={}
    for label,origin,hold in [('general',None,None),('sorted',root.digest,None),('causal',root.digest,7)]:
        region=(0,0) if hold is not None else None
        wire,_,_=make.build(t,root,[],p,q,exact=False,original_root=origin,region=region,prior_mask=hold)
        r=check.verify(t,root.digest,p,q,wire,exact=False,original_root=origin,region=region,prior_mask=hold)
        out[label]=dict(bytes=len(wire),**r.work)
    assert out['general']['semantic_leaves']==64 and out['sorted']['native_guard_joins']==6 and out['causal']['registered_guard_joins']==1
    return out


def deep():
    t=Tests(8192);p,q=t.B,t.B+1;items=[]
    for i in range(1007):
        n=0
        while True:
            name=b'a'*i+b'b'+str(n).encode();k=route(name)
            if k>>254==2:break
            n+=1
        items.append(make.atom(k,Head(i+1,1,sha256(name).digest()),name))
    tree=items[-1]
    for i in reversed(range(len(items)-1)):tree=make.fork(t,8*i+6,tree,items[i])
    g=sample(t,3,1);g[2]=tree;old=make.rearrange(t,p,q,g,False)
    wire,new,_=make.build(t,old,[],p,q,exact=True);out=check.verify(t,old.digest,p,q,wire,exact=True)
    assert new.digest==out.root and out.work['semantic_leaves']==len(items) and out.work['semantic_guard_joins']==len(items)-1
    return dict(depth=len(items)-1,bytes=len(wire),**out.work)


def run():
    B=8;t=Tests(B);p=B;q=B+1;answer={};checks=0
    for mask in range(16):
        cells=sample(t,mask);node=make.rearrange(t,p,q,cells,False);old=node.digest if node else native.EMPTY
        expected=make.rearrange(t,p,q,cells,True);new=expected.digest if expected else native.EMPTY
        inventory=[h for c in cells if c for h in make.leaves(c)];stats={}
        for exact in (False,True):
            for role in ('general','ordered','held'):
                rows=[next(make.leaves(c)).key for c in cells if c];region=(0,rows[0]) if rows and mask&3 and mask&12 else None
                origin=old if role!='general' else None
                members=rows if region and role=='held' else ()
                if not members:region=None
                w,v,_=make.build(t,node,[],p,q,exact=exact,original_root=origin,region=region,registered=members)
                out=check.verify(t,old,p,q,w,exact=exact,original_root=origin,region=region,registered=members)
                assert out.root==new;stats[str(exact)+'-'+role]=dict(bytes=len(w),**out.work)
                for leaf in inventory:
                    assert point_verify(t,new,leaf.name,make.point(t,v,leaf.name))==leaf.head;checks+=1
                assert point_verify(t,new,b'absent-from-grid',make.point(t,v,b'absent-from-grid')) is None
        answer[mask]=stats
    # Three cells: moving an unconstrained whole p=1 subtree to the opposite Q half reconstructs exactly the SAME old root.
    cells=sample(t,7,16);old=make.rearrange(t,p,q,cells,False);fake=[cells[0],cells[1],None,cells[2]]
    assert make.rearrange(t,p,q,fake,False).digest==old.digest
    broken=make.rearrange(t,p,q,fake,True);victim=next(make.leaves(cells[2]))
    assert point_verify(t,broken.digest,victim.name,make.point(t,broken,victim.name)) is None
    forged=caps.encode([b'PSswap01',11,[],[c.digest for c in fake if c]])
    rejected(lambda:check.verify(t,old.digest,p,q,forged,exact=False))
    for malformed in (None,[],False,23,[True]):
        invalid=caps.decode(forged);invalid[3][0]=malformed
        rejected(lambda:check.verify(t,old.digest,p,q,caps.encode(invalid),exact=True))
    # Concealing true Q splitting as two whole rows changes no root in this weaker lookup-preservation mode.
    noop=caps.encode([b'PSswap01',5,[],[old.l.digest,old.r.digest]])
    assert check.verify(t,old.digest,p,q,noop,exact=False).root==old.digest
    rejected(lambda:check.verify(t,old.digest,p,q,noop,exact=True))
    bank=check.Facts();w,_,_=make.build(t,old,[],p,q,original_root=old.digest)
    check.verify(t,old.digest,p,q,w,original_root=old.digest,facts=bank)
    cached,_,_=make.build(t,old,[],p,q,facts=bank);out=check.verify(t,old.digest,p,q,cached,facts=bank)
    assert out.work['opaque_fragments']==3
    dirty=check.Facts();bad=caps.decode(w);bad[3][0]=sha256(b'incorrect sibling').digest()
    rejected(lambda:check.verify(t,old.digest,p,q,caps.encode(bad),original_root=old.digest,facts=dirty));assert not dirty._facts
    # Intrinsic literal-vs-hash fixture with a real independently authenticated native hash subtree shared verbatim.
    literal=2;cells=sample(t,7,24,literal=True);feature=make.rearrange(t,literal,q,cells,False)
    canonical=hashed(t,list(make.leaves(feature)));assert canonical.digest!=feature.digest
    brid=make.original_bridges(t,canonical);other,_,_=make.build(t,feature,[],literal,q,original_root=canonical.digest,bridges=brid)
    r=check.verify(t,feature.digest,literal,q,other,original_root=canonical.digest);assert r.work.get('canonical_anchors')==1
    rejected(lambda:check.verify(t,feature.digest,literal,q,other,original_root=sha256(b'other native source').digest()))
    # Choosing literal Q leaves no such general hash-order shortcut; the name preimages are necessary in this direct grammar.
    lcells=sample(t,7,8,literal=True)
    # Here the second predicate is literal case. Populate by its actual value, using hash bit #1 as P.
    perm=[lcells[0],lcells[2],lcells[1],None];ln=make.rearrange(t,q,literal,perm,False)
    lw,_,_=make.build(t,ln,[],q,literal,exact=False);rr=check.verify(t,ln.digest,q,literal,lw,exact=False)
    assert rr.work['name_preimages']==8
    study={}
    for n in (1,2,4,8,16,32,64):
        c=sample(t,7,n);root=make.rearrange(t,p,q,c,False);members=(next(make.leaves(c[0])).key,next(make.leaves(c[2])).key);data={}
        for role in ('general','ordered','registered'):
            origin=root.digest if role!='general' else None;region=(0,members[0]) if role=='registered' else None;seeds=members if region else ()
            w,_,_=make.build(t,root,[],p,q,exact=False,original_root=origin,region=region,registered=seeds)
            oc=check.verify(t,root.digest,p,q,w,exact=False,original_root=origin,region=region,registered=seeds)
            data[role]=dict(bytes=len(w),**oc.work)
        study[n]=data
    return dict(all_masks=answer,positive_authentications=checks,unproved_opaque_forgery_rejected=True,
                wrong_root_actually_lost_key=victim.name.decode(),cached_only_bytes=len(cached),external_shared_root=r.work,
                literal_missing_fact=rr.work,uniform_row_sizes=study,balanced_minimum_depth=balanced_row(),deep_flat_disclosure=deep())


if __name__=='__main__':
    summary=run();ROOT.mkdir(parents=True,exist_ok=True);(ROOT/'core.json').write_text(json.dumps(summary,indent=2)+'\n');print(summary['uniform_row_sizes'])
