"""Price causal range libraries on genuine Sabre/sumdb origins and verify incumbent succinct receipts."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import pack
from time import perf_counter

from alphabetic_group_history import History
import alphabetic_range_service as fused
import alphabetic_source as publisher
from check_mapper_ranges_extended import inventory
import check_scaled_go_trace as large
import check_shared_window_service as held
import checkpoint_manifest as manifest
from ct_semantic_index import verified_journal
from immutable_range_ledger import Frame, Plan, Tariff, blocks, bounded, price, prefix, unlimited
from immutable_range_online import Additive, native_online_parents, online_parents
from prefix_compaction_cost import uniform_schedule
from immutable_range_lws import two_ranges, two_range_frontier
from monotone_graph import Reader
from nested_postings import Ref
from packed_digit_runs import require
import shared_manifest_source as source


ARCHIVE=Path('tmp/range-source-2026-11-22')
OUTPUT=Path('tmp/range-ledger-optimum-2026-11-22')
SCALED=Path('tmp/go-scaled-direct-2026-11-22')


def range_trace(raw):
    """Evaluate original ARinput1 bytes and hash every native preimage exactly once at its guest call site."""
    metric=Counter()
    def hashed(name,data):
        metric[name]+=blocks(len(data))
        return sha256(data).digest()
    def graft(a,b):
        l,x=a
        r,y=b
        require(l.last<r.first,'overlapping original key group')
        return Ref(l.first,r.last,l.count+r.count,hashed('posting_joins',b'NPJOIN01'+l.encode()+r.encode())),max(x,y)+1
    def regular(l,r):
        return hashed('key_forks',b'\x01'+l+r)
    def weighted(l,r):
        a,x=l
        b,y=r
        return a+b,hashed('key_forks',b'ASbranch'+pack('>Q',a)+x+pack('>Q',b)+y)
    r=Reader(raw)
    require(r.take(8)==b'ARinput1','wrong source interval input')
    policy=r.take(32)
    start,base,chain=r.number(4),r.number(8),r.take(32)
    initial=pack('>IQ',start,base)+chain
    if start==0:
        require(base==0 and chain==hashed('frame_genesis',b'CPCHAIN0'),'different source genesis')
    steps=r.number(4)
    groups={}
    for _ in range(steps):
        count,n,forest=r.number(4),r.number(4),r.take(32)
        saved=r.at
        for k,ref in source._groups(r,n):
            require(base<=ref.first<=ref.last<base+count,'invalid original range posting')
            if k not in groups:
                groups[k]=History(graft)
            height=(ref.count-1).bit_length()
            groups[k].append((ref,height),height)
        names=hashed('group_lists',b'CPGRPS01'+pack('>I',n)+raw[saved:r.at])
        chain=hashed('frame_chains',b'CPCHAIN1'+chain+b'CPSRC001'+policy+pack('>QQI',base,count,n)+forest+names)
        base+=count
    r.done()
    binary,weighted_tree=History(regular),History(weighted)
    for k,hist in sorted(groups.items()):
        ref,height=hist.root()
        value=hashed('key_entries',b'\0ASentry1'+k.to_bytes(32,'big')+ref.encode())
        binary.append(value,0)
        weighted_tree.append((1,value),height)
    if groups:
        x,y=binary.root(),weighted_tree.root()[1]
    else:
        x=hashed('empty_directories',b'')
        y=hashed('empty_directories',b'')
    out=(b'ARclaim1'+policy+initial+pack('>IQ',start+steps,base)+chain+pack('>Q',len(groups))+x+y)
    return out,metric


def material(bank,policy):
    rows=[]
    tiles=[]
    for i,tape in enumerate(bank.tapes):
        base=bank.states[i].state.size
        header,r=source.frame_header(policy,tape,base)
        groups=source._groups(r,header.groups)
        m=manifest.Manifest(policy,base,header.count,header.tiles,groups)
        require(m.statement()==header.statement,'different original group and raw forest statement')
        require(sha256(b'CPCHAIN1'+bank.states[i].vm+m.statement()).digest()==bank.states[i+1].vm,
                'different original issuance chain')
        rows.append(Frame(tuple((k,ref.count) for k,ref in groups)))
        tiles.append(len(header.tiles))
    return rows,tiles


def actual(folder,host,image,expected=None):
    checked=verified_journal(host,image,folder/'receipt')
    require(checked==(folder/'expected').read_bytes() and (expected is None or expected==checked),
            'stock verified statement differs')
    stats=re.fullmatch(r'user_cycles=(\d+) segments=(\d+)\s*',(folder/'execute.log').read_text())
    require(stats is not None,'missing original executor accounting')
    data=(folder/'input').read_bytes()
    return dict(guest=data[:8].decode(),user_cycles=int(stats[1]),segments=int(stats[2]),receipt=(folder/'receipt').stat().st_size,
                input=len(data),journal=len(checked),image=image),data


def archived(sample,case,tariff):
    area=ARCHIVE/case
    range_id=(ARCHIVE/'alphabetic_source.id').read_text().strip()
    fused_id=(ARCHIVE/'alphabetic_ranges.id').read_text().strip()
    regular={}
    objects={}
    n=tariff.epochs
    for d in sorted(area.glob('*-*')):
        a,b=map(int,d.name.split('-'))
        pub=publisher.Publisher(sample,first=a,stop=b)
        raw,claim=pub.range_job()
        result,source_data=actual(d,sample.host,range_id,claim)
        record,hashes=range_trace(source_data)
        edge=tariff.edge(a,b)
        require(source_data==raw and record==claim and len(raw)==edge['input_bytes'] and len(claim)==edge['journal_bytes']
                and all(hashes[k]==edge[k] for k in ('posting_joins','key_entries','key_forks','empty_directories',
                                                     'frame_genesis','group_lists','frame_chains')),
                'actual native SHA trace or exact archive window changed')
        regular[d.name]=dict(**result,hash_blocks=sum(hashes.values()))
        objects[(a,b)]=pub
    priors=[(bytes.fromhex(sample.images[k]),verified_journal(sample.host,sample.images[k],sample.receipts[k]))
            for k in ('ordinary','grouped')]
    siblings={}
    for name,ends in [('split',(0,2,n)),('late',(0,1,2,n))]:
        pubs=[objects[a,b] for a,b in zip(ends,ends[1:])]
        table=fused.Publisher(pubs)
        raw,claim=table.job(bytes.fromhex(range_id),priors)
        result,source_data=actual(area/name,sample.host,fused_id,claim)
        require(source_data==raw,'different full issuer/fusion assumption input')
        historical=json.loads((area/name/'results.json').read_bytes())
        require(historical['schedule']==list(ends) and historical['fused_receipt']==result['receipt'],'incorrect query archive')
        siblings[name]=dict(**result,range_receipts=len(pubs),range_blocks=sum(tariff.interval(a,b) for a,b in zip(ends,ends[1:])),
                            fusion_catalogue_blocks=4*len(pubs)-2,fusion_genesis=1,prior_journal_blocks=sum(blocks(len(j)) for _,j in priors),
                            dense=historical['sessions']['dense'],frame_1=historical['sessions']['frame-1'])
    stock=Path('tmp/alphabetic-source-2026-11-22/nested')
    direct=publisher.Publisher(sample)
    raw,expected=direct.job(priors,weighted=True)
    direct_cost,loaded=actual(stock/case,sample.host,(stock/'alphabetic_source.id').read_text().strip(),expected)
    require(loaded==raw,'different actual direct dual-directory snapshot')
    direct_cost['assumptions']=len(priors)
    extension={}
    h=144 if case=='go' else 256
    newer,_,full,cover,parts,mapper,prior=inventory(case,h,ARCHIVE)
    headers=source.source_headers(newer)
    tail=cover.archives[-1]
    base=publisher.Publisher(newer,stop=tail.first)
    resumed=fused.Publisher([base,tail])
    static_id=(stock/'alphabetic_source.id').read_text().strip()
    raw_id=(ARCHIVE/'raw/alphabetic_ranges.id').read_text().strip()
    resume_id=(ARCHIVE/'resume/alphabetic_ranges.id').read_text().strip()
    range_image=bytes.fromhex(range_id)
    # The retained 128-record prefix is a single RFC peak for both genuine original traces.
    require(base.size==128 and base.raw==newer.tree.at(128).root,'different earlier signed raw prefix')
    prefix_claim=verified_journal(sample.host,static_id,stock/case/'receipt')
    snapshot_prefix=(bytes.fromhex(static_id),prefix_claim,[base.raw])
    variants={
        'range':(range_id,tail.range_job(),[]),
        'snapshot':(static_id,full.job(prior,weighted=True),[mapper]),
        'combined':(raw_id,cover.job(range_image,prior,headers=headers),[mapper,*parts]),
        'resume':(resume_id,resumed.job(range_image,prior,headers=headers[tail.first:],prefix=snapshot_prefix),
                  [mapper,stock/case/'receipt',parts[-1]])}
    native_path=area/str(h)/'resume-native'/'receipt'
    if native_path.is_file():
        native=[(bytes.fromhex(newer.images[k]),verified_journal(sample.host,newer.images[k],newer.receipts[k]))
                for k in ('ordinary','grouped')]
        variants['resume-native']=(resume_id,resumed.job(range_image,native,headers=headers[tail.first:],prefix=snapshot_prefix),
                                   [*newer.receipts.values(),stock/case/'receipt',parts[-1]])
    for kind,(image,(raw,claim),assumes) in variants.items():
        d=area/str(h)/kind
        if (d/'receipt').is_file():
            result,data=actual(d,sample.host,image,claim)
            require(data==raw,'different fixed source, published roots, or assumption roles')
            if data[:8]==b'ARinput1':
                output,trace=range_trace(data)
                require(output==claim,'different physical extension range')
                result['hash_blocks']=sum(trace.values())
            extension[kind]=dict(**result,assumptions=len(assumes),assumption_receipt_bytes=sum(p.stat().st_size for p in assumes))
    return dict(held_prior_journal_sizes=[len(j) for _,j in priors],archived_intervals=regular,fused=siblings,
                dual_original_snapshot=direct_cost,
                single_new_physical_issuance=dict(size=h,proofs=extension))


def summarize(t,plan,weight):
    levels=plan.depths()
    n=t.epochs
    components=Counter()
    peak_input=peak_groups=0
    for b,a in enumerate(plan.parents,1):
        edge=t.edge(a,b)
        peak_input=max(peak_input,edge['input_bytes'])
        peak_groups=max(peak_groups,edge['groups'])
        components.update(edge)
    require(components['blocks']+sum(q*d for q,d in zip(weight,levels,strict=True))==plan.cost,'different lifecycle sum')
    return dict(score_including_constant=plan.cost,**components,peak_range_input_bytes=peak_input,peak_range_groups=peak_groups,
                native_range_plus_catalogue_blocks=components['blocks']+4*sum(levels)-2*n,max_ranges=max(levels,default=0),sum_cover_ranges=sum(levels),
                counts_by_width=dict(Counter(levels)),fusion_catalogue_blocks=4*sum(levels)-2*n,
                range_assumptions_across_fusions=sum(levels),range_journal_inputs_to_fusions=204*sum(levels),
                range_receipts=n,optional_fused_publications=n,parents=plan.parents)


def run(case,folder,levels):
    if case=='large':
        _,_,_,bank,views,_,status=large.build(SCALED,save=False)
        policy=bytes.fromhex(status['signed_policy'])
        ends=[views[i].size for i in range(1,len(views))]
        refs=status['physical_held_sizes']
        signed=json.loads((SCALED/'source.json').read_text())['signed_size']
        sample=None
    else:
        sample=held.open128(case)
        bank=sample.ordinary
        policy=sample.trust.policy
        ends=[v.size for v in sample.views['ordinary'][1:]]
        refs=[0,*ends]
        signed=sample.sources['ordinary'][2]
    frames,tiles=material(bank,policy)
    t=Tariff(frames)
    n=t.epochs
    require(n==len(ends),'different normalized issuance calendar')
    genuine=archived(sample,case,t) if sample else {}
    weights=[4]*n
    begin=perf_counter()
    stats={}
    fast=two_ranges(t,weights,stats=stats)
    fast_seconds=perf_counter()-begin
    begin=perf_counter()
    # Each fused publication costs 4*d-2. The -2 per prefix is constant across plans.
    weighted=bounded(t,min(levels,n),weights)
    sha_only=bounded(t,min(levels,n))
    cubic_seconds=perf_counter()-begin
    assert weighted[2].cost==fast.cost
    summary={str(j):summarize(t,p,weights) for j,p in weighted.items()}
    source_only={str(j):summarize(t,p,[0]*n) for j,p in sha_only.items()}
    frontier=two_range_frontier(t)
    points={k:dict(range_blocks=p.cost,range_assumptions=2*n-k,fusion_catalogue_blocks=4*(2*n-k)-2*n) for k,p in frontier.items()}
    lowest=None
    for k in reversed(range(1,n+1)):
        v=points[k]['range_blocks']
        points[k]['nondominated']=lowest is None or v<lowest
        lowest=v if lowest is None else min(lowest,v)
    assert min(x['range_blocks']+x['fusion_catalogue_blocks'] for x in points.values())==fast.cost-2*n
    # One Fenwick prefix parent per endpoint, with dyadic source chunks and a hop count equal to popcount.
    fenwick=tuple(i-(i&-i) for i in range(1,n+1))
    controls={}
    for name,parents in [('full-prefix-each',tuple(0 for _ in frames)),('singleton-each',tuple(range(n))),
                         ('fenwick',fenwick)]:
        p=Plan(parents,price(t,parents,weights))
        controls[name]=summarize(t,p,weights)
    mandatory=[ends.index(s)+1 for s in refs if s]
    pinned=two_ranges(t,weights,singletons=mandatory)
    controls['two-with-old-singleton-pins']=summarize(t,pinned,weights)
    controls['unrestricted-optimum']=summarize(t,unlimited(t,weights),weights)
    # Extra SHA-256 native calls in the one-pass ASinput2 snapshot over the same normalized groups.
    # Every raw tile is an opaque prior one and the final root joins exactly T-1 times.
    sum_tiles=prefix(tiles)
    forest_cost=prefix(blocks(12+32*z) for z in tiles)
    def raw_addition(j):
        return forest_cost[j]+2*(sum_tiles[j]-1)
    controls_online={}
    add=bounded(Additive(t),min(levels,n))
    for j,ap in add.items():
        row={}
        for label,parents in [('additive-offline',ap.parents),('uniform-known-horizon',uniform_schedule(n,j)),
                               ('brb-online',tuple(online_parents(frames,j))),('native-general-online',tuple(native_online_parents(frames,j)))]:
            p=Plan(parents,price(t,parents,weights))
            summary_j=summarize(t,p,weights)
            require(summary_j['max_ranges']<=j,'online/approximate plan exceeds original fan-in')
            row[label]={k:summary_j[k] for k in ('blocks','fusion_catalogue_blocks','sum_cover_ranges','max_ranges')}
        require(row['additive-offline']['blocks']<=2*sha_only[j].cost,'additive approximation exceeded ratio')
        require(row['brb-online']['blocks']<=2*j*sha_only[j].cost,'online schedule exceeded ratio')
        require(row['native-general-online']['blocks']+4*n<=j*(sha_only[j].cost+4*n),'general online schedule exceeded ratio')
        controls_online[j]=row
    snapshot=dict(single_final=dict(range=t.edge(0,n),raw_forest_and_joins=raw_addition(n)),
                  every_prefix=dict(range=controls['full-prefix-each']['blocks'],raw_forest_and_joins=sum(raw_addition(i) for i in range(1,n+1))),
                  separately_per_snapshot=dict(prior_hash_blocks_per_84_byte_cpcarry_journal=blocks(84),
                                               prior_assumptions_per_bare_snapshot=1),
                  endpoint_note='One retrospective snapshot serves old windows under an independently authorized common later cover.')
    out=dict(case=case,records=ends[-1],signed_size=signed,calendar=ends,held_root_sizes=refs,policy=policy.hex(),
             normalized_groups=t.groups[-1],route_keys=t.distinct,compressed_occurrence_events=t.occ.points,
             persistent_counter_nodes=len(t.occ.count)-1,frames=n,actual=genuine,
             fixed_fusion_genesis_blocks_per_publication=1,fusion_fixed_prior_hashes_and_assumptions_separate=True,
             fast_width_two=dict(**stats,optimizer_seconds=fast_seconds),cubic_reference_seconds=cubic_seconds,
             optimized_range_and_fusion=summary,optimized_range_only=source_only,controls=controls,static_snapshot=snapshot,
             exact_two_range_tradeoff=points,controls_online=controls_online)
    folder.mkdir(parents=True,exist_ok=True)
    (folder/(case+'.json')).write_text(json.dumps(out,indent=2)+'\n')
    print(json.dumps(dict(case=case,frames=n,groups=t.groups[-1],keys=t.distinct,stats=stats,hold=refs,
        source={j:(x['blocks'],x['sum_cover_ranges']) for j,x in source_only.items()},
        fused={j:(x['blocks'],x['fusion_catalogue_blocks']) for j,x in summary.items()},
        controls={k:(v['blocks'],v['fusion_catalogue_blocks']) for k,v in controls.items()},
        snapshot=snapshot['single_final'],actual=genuine['single_new_physical_issuance'] if genuine else None)),flush=True)
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('--out',type=Path,default=OUTPUT)
    p.add_argument('--levels',type=int,default=8)
    args=p.parse_args()
    run(args.case,args.out,args.levels)
