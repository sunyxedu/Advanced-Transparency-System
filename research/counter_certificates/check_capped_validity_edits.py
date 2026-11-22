"""Verify the (3,1) chronological envelope and sparse capped recodings against independent original Age receipts."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
from types import SimpleNamespace

from age_biased_catalogue import geometry
import capped_validity_edits as update
import capped_validity_recode as recode
from capped_age_catalogue import boundary,capped_geometry,CappedCatalogue
import checkpoint_manifest as manifests
from check_extended_source_queries import questions
from check_pascal_source_queries import reject
from check_shared_window_service import wanted,open128
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import fork_checkpoint as carry
from omega_age_catalogue import omega_mass_run
from original_extension_indexes import build_case
from rank_page_cover import Directory
import shared_issuance_cover as issued
from shared_window_service import release
from validity_history import History,Nodes
import validity_source as official
import validity_update_source as stepped


def height(g,i):
    a=0;b=g.count;d=0
    while a+1<b:
        k=g.split(a,b);d+=1
        if i<k:b=k
        else:a=k
    return d


def envelope():
    rng=Random(8581);checks=0;actual=[-99,-99];last=None
    for n in sorted(set(range(1,258))|{(1<<j)+x for j in range(9,64) for x in (-1,0,1,9) if x+(1<<j)<1<<64}):
        middle=boundary(n);g=capped_geometry(n);ceil=(n-1).bit_length()
        ids=range(n) if n<=258 else {0,n-1,min(middle,n-1),max(0,middle-1),*(rng.randrange(n) for _ in range(9))}
        for i in ids:
            d=height(g,i);omega=omega_mass_run(i)[0];assert d<=min(omega+3,ceil+1),(n,i,d)
            actual=[max(actual[0],d-omega),max(actual[1],d-ceil)];checks+=1
        if last is not None:assert 0<=middle-boundary(last)<=n-last
        last=n
    weights=[1<<(6-min(6,omega_mass_run(i)[0]+2)) for i in range(32)]
    assert sum(weights)==66>64
    return dict(checked_leaf_depths=checks,max_observed_age_overhead=actual[0],max_observed_uniform_overhead=actual[1],
                kraft_refutation_2_1=dict(current=32,numerator=sum(weights),denominator=64))


def artificial():
    rng=Random(46619);v=lambda a:sha256(str(a).encode()).digest();checks=0;motion=0
    for n in [0,1,2,3,4,5,7,8,15,16,17,21,22,31,32,62,64,128,256]:
        old=[v(i) for i in range(n)]
        for more in [0,1,2,5,18,64,257]:
            for count in [0,1,min(7,n)]:
                fresh=old+[v(i) for i in range(n,n+more)]
                for i in rng.sample(range(n),min(n,count)):fresh[i]=v(-i-101)
                prev,wire,after,stats=update.make(old,fresh);expected=update.dense(fresh,geometry)[1];cap=update.dense(fresh,capped_geometry)[1]
                shared,control=same_target(fresh,expected,cap)
                assert control['wire_bytes']<=32*len(fresh)
                assert update.bootstrap(n,prev.original,b''.join(old))==prev
                assert update.verify(prev,len(fresh),expected,wire,stats=True)==(after,stats) and after.capped==cap
                if old or fresh:
                    state=CappedCatalogue()
                    if n:assert state.publish(0,old).digest==prev.capped
                    if fresh:
                        mutation=[(i,b) for i,(a,b) in enumerate(zip(old,fresh)) if a!=b]
                        assert state.publish(1 if n else 0,fresh[n:],mutation).digest==after.capped
                if wire:
                    reject(lambda:update.verify(prev,len(fresh),expected,wire[:-1]));reject(lambda:update.verify(prev,len(fresh),expected,wire+b'x'))
                    reject(lambda:update.verify(prev,len(fresh),v('other source'),wire))
                    # A prior supplied as an opaque root is part of the trusted input. Replacing that authority can
                    # change the output. In every case the original, correctly bootstrapped cap must be unrecoverable.
                    try:foreign=update.verify(replace(prev,capped=v('other capped')),len(fresh),expected,wire)
                    except ValueError:pass
                    else:assert foreign.capped!=cap and stats.get('suffix_root_references',0)+stats.get('prefix_root_references',0)>0
                    if stats['moved_old_separately']:
                        i=28+72*stats['rewrites']+32*more;bad=wire[:i]+bytes([wire[i]^1])+wire[i+1:];reject(lambda:update.verify(prev,len(fresh),expected,bad));motion+=1
                checks+=1
    return dict(transitions=checks,old_moved_hash_mutations=motion)


def same_target(leaves,source,cap):
    n=len(leaves);nodes,original=update.dense(leaves,geometry);assert original==source
    packet=recode.make(n,lambda i,j:nodes[i,j])
    assert recode.read(n,source,packet)==cap
    if packet:
        bad=packet[:-1]+bytes([packet[-1]^1]);reject(lambda:recode.read(n,source,bad))
        reject(lambda:recode.read(n,source,packet[:-1]))
    blocks=len(recode.plan(n).blocks)
    return packet,dict(geometric_common_blocks=blocks,wire_bytes=len(packet),disclosed_hashes=len(packet)//32,
                       native_joins=2*max(0,blocks-1),sha256=sha256(packet).hexdigest())


def history(s):
    return History(sorted((route(k),i,TreeHash.leaf(s.raw[i])) for i,names in enumerate(s.labels) for k in set(names)))


def authenticated(s,kind,source,receipt,images,step):
    base,update_id,bh=images
    code=update_id if step else base
    public=verified_journal(s.host,code.hex(),receipt)
    data=stepped.unwrap(public,update_id,base,bh) if step else public
    native=verified_journal(s.host,s.images[kind],s.receipts[kind]);parts=[b'',native,s.signature]
    live=official.bind(kind,s.trust,bh,s.images[kind],s.notes,[],parts,data)
    assert live.uniform is False and live.end.size==len(s.raw) and live.native[2]==s.sources[kind][2]
    return live,dict(issuer=code.hex(),stock_receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),bytes=receipt.stat().st_size)


def save_edit(where,prior,after,wire):
    where.mkdir(exist_ok=True,parents=True)
    (where/'capped.edit').write_bytes(wire)
    pins=dict(old_count=prior.count,old_original=prior.original.hex(),old_capped=prior.capped.hex(),
              new_count=after.count,new_original=after.original.hex())
    (where/'public-pins.json').write_text(json.dumps(pins,sort_keys=True)+'\n')


def read_detached(pins,edit):
    p=json.loads(pins.read_text())
    prior=update.Roots(p['old_count'],bytes.fromhex(p['old_original']),bytes.fromhex(p['old_capped']))
    result,work=update.verify(prior,p['new_count'],bytes.fromhex(p['new_original']),edit.read_bytes(),stats=True)
    return dict(new_count=result.count,new_capped=result.capped.hex(),sparse=work)


def actual(case,begin,end,base,root,out):
    s=build_case(case,end,root=root);prior=open128(case,temporary=root) if begin==128 else build_case(case,begin,root=root)
    images=tuple(bytes.fromhex(p.read_text().strip()) for p in [base/'approved/age_validity_source.id',base/'step-approved/age_validity_step.id',root/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id'])
    previous=base/case/str(begin)/'bh/receipt';current=base/case/str(end)/f'from{begin}-native/receipt'
    a=history(prior);b=history(s);old=tuple(x.digest() for x in a.objects);new=tuple(x.digest() for x in b.objects)
    cached,wire,after,stats=update.make(old,new);cold_seed=b''.join(old)
    small,orig_old=authenticated(prior,'ordinary',base,previous,images,False);end_state,orig_new=authenticated(s,'ordinary',base,current,images,True)
    assert (small.count,small.root)==(len(old),cached.original) and (end_state.count,end_state.root)==(len(new),after.original)
    states,clocks=issued.verify_with_clocks(end_state.native,[small.end.epoch],s.catalogues['ordinary'].prove([small.end.epoch]));n,h,_=release('ordinary',states[small.end.epoch]);assert (n,h,clocks[small.end.epoch])==(begin,small.end.raw,small.end.chain)
    auth_old=update.bootstrap(small.count,small.root,cold_seed);assert auth_old==cached
    trusted=update.verify(auth_old,end_state.count,end_state.root,wire);assert trusted==after
    shape=capped_geometry(len(new));b.tree=Nodes(new,shape);b.root=b.tree.root;b.uniform=shape;assert b.root==trusted.capped
    src=SimpleNamespace(cuts=[end_state.end]);queries={}
    for kind in ('ordinary','grouped'):
        actual_tip,_=authenticated(s,kind,base,current,images,True);bound=replace(actual_tip,uniform=shape,root=trusted.capped)
        qs=s.requests[kind];body=official.build(s,src,b,kind,qs);answers=official.read(kind,bound,qs,body);assert tuple(answers)==tuple(wanted(s,qs))
        queries[kind]=dict(questions=len(qs),returned=sum(map(len,answers)),actual_signed_size=actual_tip.native[2],literal_query_evidence_bytes=len(caps.encode(body)))
    where=out/(case+str(end));save_edit(where,auth_old,after,wire);(where/'old-age-bootstrap').write_bytes(cold_seed)
    shared,control=same_target(new,end_state.root,trusted.capped);(where/'current-age-fragments').write_bytes(shared)
    # The last opaque byte is not a new issuer and cannot replace the original proof or any old retained node.
    if wire:
        bad=wire[:-1]+bytes([wire[-1]^1]);reject(lambda:update.verify(auth_old,len(new),end_state.root,bad))
    return dict(case=case,previous_size=begin,size=end,old_original=orig_old,new_original=orig_new,
                old_age=small.root.hex(),new_age=end_state.root.hex(),old_capped=cached.capped.hex(),new_capped=trusted.capped.hex(),
                old_bootstrap_bytes=len(cold_seed),fresh_full_vector_bytes=32*len(new),fresh_common_fragments=control,sparse=stats,wire_sha256=sha256(wire).hexdigest(),
                separately_certified_original_required=True,old_capped_initialized_from_verified_full_previous_age=True,queries=queries)


def moving_go(base,root,out):
    start,end,epoch=16,144,1
    s=build_case('go',end,root=root)
    images=tuple(bytes.fromhex(p.read_text().strip()) for p in (
        base/'approved/age_validity_source.id',base/'step-approved/age_validity_step.id',
        root/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id'))
    bootstrap,step,flat=images
    newer,receipt_new=authenticated(s,'ordinary',base,base/'go/144/from128-native/receipt',images,True)
    path=s.catalogues['ordinary'].prove([epoch])
    states,clocks=issued.verify_with_clocks(newer.native,[epoch],path)
    n,raw,_=release('ordinary',states[epoch]);assert n==start
    old_carry=root/'recursive-source-2026-11-20/source-go/1/source.receipt'
    original=verified_journal(s.host,s.trust.raw_image.hex(),old_carry)
    assert original==carry.source_journal(s.trust.policy,start,epoch,clocks[epoch])

    # A single original CPSRC001 manifest binds every named position and the raw frontier.
    witness=caps.encode([[TreeHash.leaf(row) for row in s.raw[:start]],[list(v) for v in s.labels[:start]]])
    leaves,labels=caps.decode(witness)
    manifest,_=manifests.from_leaves(s.trust.policy,0,leaves,labels)
    assert carry.append(carry.EMPTY_CHAIN,manifest.statement())==clocks[epoch]
    raw_tree=Directory(TreeHash,True)
    for leaf in leaves:raw_tree.append_leaf(leaf)
    assert raw_tree.at(start).root==raw
    old_history=History(sorted((route(k),i,h) for i,(h,names) in enumerate(zip(leaves,labels,strict=True)) for k in set(names)))
    old=tuple(v.digest() for v in old_history.objects)

    # This independent stock kernel omits an internal issuer. We verified its original issuer,
    # the old raw pin, and the full normalized old frame separately above.
    kernel=base/'go/144/genesis16/receipt'
    core=stepped.unwrap(verified_journal(s.host,step.hex(),kernel),step,bootstrap,flat,allow_core=True)
    computed=(b'AVcore01'+b'\1\0'+bytes(32)+s.trust.policy+pack('>IQ',epoch,start)+raw+clocks[epoch]
              +pack('>IIQ',len(old_history.rows),len(old_history.keys),len(old))+old_history.root)
    assert core==computed
    new=tuple(v.digest() for v in history(s).objects)
    old_roots,wire,after,work=update.make(old,new)
    prior=update.bootstrap(len(old),old_history.root,b''.join(old))
    assert prior==old_roots and newer.count==len(new) and update.verify(prior,newer.count,newer.root,wire)==after
    assert after.capped==Nodes(new,capped_geometry(len(new))).root
    assert work['old_middle']<work['new_middle'] and work['moved_old_separately']>0
    offset=28+72*work['rewrites']+32*work['append']
    bad=wire[:offset]+bytes([wire[offset]^1])+wire[offset+1:]
    reject(lambda:update.verify(prior,newer.count,newer.root,bad))
    folder=out/'go16-to144';save_edit(folder,prior,after,wire)
    (folder/'whole-earlier-original-frame').write_bytes(witness)
    shared,control=same_target(new,newer.root,after.capped);(folder/'current-age-fragments').write_bytes(shared)
    def receipt_info(p):
        return dict(bytes=p.stat().st_size,sha256=sha256(p.read_bytes()).hexdigest())
    return dict(case='go',previous_size=start,size=end,old_original_carry=receipt_info(old_carry),
                old_age_core=receipt_info(kernel),new_original=receipt_new,old_source_policy=s.trust.policy.hex(),
                old_original_carry_image=s.trust.raw_image.hex(),old_chain=clocks[epoch].hex(),old_raw=raw.hex(),
                old_actual_signed_size=newer.native[2],old_native_issuance_path_bytes=len(path),
                one_original_manifest_opening_bytes=len(witness),old_occurrences=len(old_history.rows),old_keys=len(old_history.keys),
                old_count=prior.count,old_age=prior.original.hex(),old_capped=prior.capped.hex(),new_age=newer.root.hex(),
                new_capped=after.capped.hex(),new_full_vector_bytes=32*len(new),old_bootstrap_from_known_frame_additional_bytes=0,
                sparse=work,fresh_common_fragments=control,moved_leaf_mutation_rejected=True,wire_sha256=sha256(wire).hexdigest())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);mode=p.add_mutually_exclusive_group()
    mode.add_argument('--case',choices=('go','sabre'));mode.add_argument('--moving-go',action='store_true')
    mode.add_argument('--read',nargs=2,metavar=('TRUSTED_PUBLIC_PINS','EDIT'),type=Path)
    p.add_argument('--root',type=Path,default=Path('tmp'))
    p.add_argument('--source',type=Path,default=Path('tmp/age-validity-2026-11-22'));p.add_argument('--out',type=Path,default=Path('tmp/capped-validity-edits-2026-11-22'))
    a=p.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    if a.read:res=read_detached(*a.read)
    elif a.moving_go:res=moving_go(a.source,a.root,a.out)
    elif a.case:
        start,stop=(128,144) if a.case=='go' else (256,464);res=actual(a.case,start,stop,a.source,a.root,a.out)
    else:res=dict(depth=envelope(),sparse=artificial())
    print(json.dumps(res,sort_keys=True))
