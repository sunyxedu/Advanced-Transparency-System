"""Compare the bounded one-extra/fallback rule with exact local optimum on real authenticated source rows."""

from collections import Counter,defaultdict
from contextlib import ExitStack
import json
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
from time import process_time

from bench_split_native_service import opened
from catalog_splice_epoch import peak_sizes
from catalog_splice_height import endpoint,refine_height,try_refine_height
from catalog_splice_storage import Archive
from check_catalog_splice_source import OUT as ORIGINAL,collect
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from issued_catalog_splice import verify
from macro_height_splice import certify,choose,retained_target,verify_cut,verify_planner
from ordered_catalog_receipt import digest,verify_merge,verify_proposed
from ordered_catalog_splice import assemble,coarsest,leaf
from rank_page_batches import Ed25519
from vindex_external_audit import SourceValues


OUT=Path('tmp/macro-height-splice-2026-11-25')


def measure_pair(a,b):
    out,p,r,info=certify(a,b)
    pins=digest(a),digest(b)
    target=digest(out)
    assert verify_cut(pins,p,expected=target,cap=info['limit'])==(target,info['pieces'])
    assert verify_planner(pins,r,expected=target)==(target,info['pieces'],info['phase'])
    smaller,num,method=retained_target(pins,r,out)
    assert (verify_proposed if method=='explicit' else verify_merge)(pins,smaller,result=target,height=info['limit'])[0]==target
    base=coarsest(a,b)
    if info['phase']=='coarsest':
        opt=len(base)
    elif info['phase']=='one-extra':
        assert endpoint(base)>1<<info['limit']
        opt=len(base)+1
    else:
        exact=try_refine_height(base,info['limit'],8)
        if exact is None and info['size']<=192:
            exact=refine_height(base,info['limit'])
        opt=None if exact is None else len(exact)
    assert opt is None or opt<=info['pieces']
    info.update(optimal=opt,new_digest=target.hex(),old=[h.hex() for h in pins],source_height=[a.head.height,b.head.height],
                retained_target_pieces=num,retained_target_bytes=len(smaller),retained_target_encoding=method,
                semantic_native_SHA=5*info['pieces']-6,
                reproduced_native_SHA=3*info['verified_frontier']+2*info['pieces']-6)
    return info


def original_pairs(case,rows,raw,dates,leaves,policy,prefix):
    folder=ORIGINAL/case
    table_out={}
    for mode in ('published-avl','published-splice'):
        trust,claims=decode((folder/(mode+'.audit')).read_bytes())
        assert trust==decode((folder/(mode+'.trust')).read_bytes()) and trust[:3]==[case.encode(),mode.encode(),policy]
        old,pins=0,[]
        issuer=Ed25519()
        registry=defaultdict(dict)
        tip=sha256(encode([trust[:3],[m for (m,_),_ in claims]])).digest()
        with ExitStack() as stack:
            source=opened(stack,SourceValues(folder,existing=True))
            bank=opened(stack,Archive(folder/'common',folder/(mode+'.rows'),tip,raw_digest=lambda p:source.subroot(p,1)))
            for t,((m,sig),packet) in zip(dates,claims,strict=True):
                tag,origin,tag_mode,mapper,end,rr,n,current=decode(m)
                assert issuer.verify(trust[-1],m,sig) and tag==b'CAT-local-release-01' and [origin,tag_mode,mapper]==trust[:3]
                assert end==t and rr==raw.at(t).root and n==prefix[t]
                pins,_=verify(old,pins,leaves[old:n],packet,mode,claimed=current)
                assert pins==current
                start=0
                for i,(width,v,hv) in enumerate(zip(peak_sizes(n),bank.query().peaks(n),pins,strict=True)):
                    assert v.head.n==width and digest(v)==hv
                    if v.head.height<=width.bit_length():
                        registry[width].setdefault(start,(t,i,v))
                    start+=width
                old=n
            usable=[size for size,states in sorted(registry.items()) if size>=4 and len(states)>=2]
            assert usable
            scales=sorted({usable[j*(len(usable)-1)//min(4,len(usable)-1)] for j in range(min(5,len(usable)))}) if len(usable)>1 else usable
            samples=[]
            for size in scales:
                spans=sorted(registry[size])
                lo,hi=spans[0],spans[-1]
                t1,i1,a=registry[size][lo]
                t2,i2,b=registry[size][hi]
                z=measure_pair(a,b)
                z.update(width=size,raw_cutoffs=[t1,t2],signed_peak_indices=[i1,i2],normalized_starts=[lo,hi],
                         intervening_occurrences=hi-lo-size)
                assert z['intervening_occurrences']>=0
                samples.append(z)
            # Search a separate small cap-limited cohort for nontrivial root-local outcomes.
            pairs=[]
            for size in usable:
                if size>128:
                    continue
                starts=sorted(registry[size])
                links={(j,j+1) for j in range(len(starts)-1)}
                links.update((j,len(starts)-1-j) for j in range(len(starts)//2))
                pairs.extend((size,starts[i],starts[j]) for i,j in sorted(links))
            Random(118911).shuffle(pairs)
            found={};phases=Counter()
            for size,lo,hi in pairs[:300]:
                t1,i1,a=registry[size][lo];t2,i2,b=registry[size][hi]
                _,detail=choose(a,b)
                name=detail['phase'];phases[name]+=1
                if name!='coarsest' and name not in found:
                    z=measure_pair(a,b)
                    z.update(width=size,raw_cutoffs=[t1,t2],signed_peak_indices=[i1,i2],normalized_starts=[lo,hi],
                             intervening_occurrences=hi-lo-size)
                    found[name]=z
            table_out[mode]=dict(complete_verified_issuances=len(claims),eligible_widths=usable,paired_samples=samples,
                                 targeted_phases=dict(phases),targeted_examples=found)
    return table_out


def source_lifecycle(leaves,dates,prefix):
    stack=[];phase=Counter();by_epoch=[];exceptions=[];total=Counter()
    start=0
    for date in dates:
        end=prefix[date]
        local=Counter()
        for v in leaves[start:end]:
            while stack and stack[-1].head.n==v.head.n:
                left,right=stack.pop(),v
                parts,z=choose(left,right)
                v=assemble([c for _,c in parts])
                assert v.head.height<=z['limit']
                phase[z['phase']]+=1;local['closed']+=1;local['joins']+=len(parts)-1
                if z['phase']=='macro':
                    comp=measure_pair(left,right)
                    assert comp['new_digest']==digest(v).hex()
                    if len(exceptions)<12:
                        exceptions.append(dict(raw_release=date,**comp))
                    if comp['optimal'] is None:
                        local['local_optimum_unconfirmed']+=1
                    else:
                        local['same_inputs_extra_vs_exact']+=len(parts)-comp['optimal']
                else:
                    # Zero or one additional split is provably optimum on these old roots.
                    local['certified_zero_or_one_optimal']+=1
            stack.append(v)
        start=end
        total.update(local)
        by_epoch.append(dict(raw_size=date,normalized=end,**local,roots=[digest(v).hex() for v in stack]))
    assert sum(phase.values())==len(leaves)-len(stack)
    return dict(phases=dict(phase),totals=dict(total),macro_examples=exceptions,release_count=len(by_epoch),
                checked_original_cutoffs=[(b['raw_size'],b['normalized']) for b in by_epoch],
                release_digest=sha256(encode(by_epoch)).hexdigest())


def run(case):
    rows,raw,dates,names,second,policy,auth=collect(case)
    assert [sorted(set(row)) for row in names]==[sorted(set(row)) for row in second]
    leaves=[];prefix=[0]
    for p,keys in enumerate(second):
        h=TreeHash.leaf(rows[p]);leaves.extend(leaf(k,p,h) for k in sorted(set(keys)));prefix.append(len(leaves))
    now=process_time()
    samples=original_pairs(case,rows,raw,dates,leaves,policy,prefix)
    lifecycle=source_lifecycle(leaves,dates,prefix)
    result=dict(source=case,raw_rows=len(rows),raw_bytes=sum(map(len,rows)),normalized=len(leaves),distinct_names=len({v.head.lo[0] for v in leaves}),
                original_authority=auth,mapper=policy.hex(),independent_signed_pairs=samples,
                derived_chronological_control=lifecycle,local_evaluation_cpu=process_time()-now)
    OUT.mkdir(exist_ok=True,parents=True)
    (OUT/(case+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(case,lifecycle['phases'],lifecycle['totals'],flush=True)


if __name__=='__main__':
    run(sys.argv[1])
