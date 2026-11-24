"""Compare literal, complete and bounded-delta projection histories under the original VIndex map roots."""

from argparse import ArgumentParser
from collections import Counter,defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import perf_counter
from subprocess import run
import sys
import zstandard

from check_signed_mpt_projection import AREA as FULL,Issued,check_official,panels,read_bank
from check_vindex_dated_storage import OLD,LARGE
from check_shared_window_genesis import config
from check_causal_native_archive import authority
from ct_cold_disclosure import TreeHash
from rfc_catalog_query import verify_inclusion
from vindex_history import Opening,verify_positions
from vindex_cold_windows import authenticate_raw
from external_prefix_caps import decode,encode
from mpt_moment_history import Archive,Event,Timeline,blocked_series,build,segment_plan,selector_widths
from ct_semantic_index import varint
from native_mpt_projection import Original,verify
from native_sibling_syndromes import moments
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive as MapArchive
from vindex_external_audit import verify_lookup


AREA=Path('/dev/shm/vindex-bounded-moment-history')
FINAL=Path('tmp/bounded-native-moment-archives-2026-11-24')



def full_stream(where):
    # A cold old layer may have to decompress the entire common stream. Do
    # not mistake its archivable byte length for a bounded random read.
    if not (where/'dates').is_file():return None
    whole=encode([(where/'dates').read_bytes(),(where/'sides').read_bytes()]);packed=zstandard.ZstdCompressor(level=9).compress(whole)
    require(zstandard.ZstdDecompressor().decompress(packed)==whole,'lossy full-history archive')
    return dict(zstd9_bytes=len(packed),full_decoded_bytes=len(whole))

def persist(store):
    destination=FINAL/store.name;destination.mkdir(parents=True,exist_ok=True)
    for name in ('report.json','all-4','mixed-complete.cbor'):
        source=store/name
        if source.is_file():
            temp=destination/(name+'.partial');temp.write_bytes(source.read_bytes());temp.replace(destination/name)


def retest(case,budget):
    store=AREA/f'{case}-{budget}';source=LARGE if case=='go' else OLD/({'go49152':'go49152','sabre':'sabre8192','argon':'argon24576'}[case])/'dated'
    p=store/'report.json';report=json.loads(p.read_bytes());report['unbounded_whole_stream']=full_stream(FULL/f'{case}-{budget}');report['native_queries']=queries(case,store,FULL/f'{case}-{budget}',source,NativePlan(source),budget)
    p.write_text(json.dumps(report,indent=2)+'\n');persist(store);print(case,'verified and retained',len(report['native_queries']),'genuine historical queries',flush=True)


def compare_source(case,budget):
    source=LARGE if case=='go' else OLD/({'go49152':'go49152','sabre':'sabre8192','argon':'argon24576'}[case])/'dated'
    native=NativePlan(source);writer=Issued(native);existing=FULL/f'{case}-{budget}';store=AREA/f'{case}-{budget}'
    store.mkdir(exist_ok=True,parents=True)
    expected=[];height=[];previous_ids={};timelines=defaultdict(Timeline);eligible=defaultdict(set);stats=Counter();per_height=defaultdict(Counter);widths=[]
    tic=perf_counter()
    for e in range(native.epochs+1):
        snap=Original(writer,e);old_layers=snap.tree.layers;highest=max(old_layers,default=0);height.append(highest)
        original=read_bank(existing,e) if (existing/'sides').exists() else snap.checks(budget,native.hashes.__getitem__)
        want=[tuple(v) for v in original];expected.append(want);widths.append(list(map(len,want)))
        require(len(want)==highest,'incorrect ordinary historical height')
        for h in range(1,max(highest,max(previous_ids,default=0))+1):
            local=old_layers.get(h,());ids=tuple(snap.ids[x] for x in local);old=previous_ids.get(h,())
            if old==ids and h<=highest and e>0:
                # The mass and shape of an identical native immutable ID have
                # not changed. A separately computed original bank is checked.
                require(timelines[h].bank==want[h-1],'changed checks for identical native terms')
                continue
            prior={x:i for i,x in enumerate(old)};ctr=per_height[h];ctr['visited_dates']+=1;ctr['native_rank_positions_compared']+=max(len(ids),len(old))
            ctr['same_native_id_at_moved_rank']+=sum(x in prior and prior[x]!=i for i,x in enumerate(ids));ctr['new_native_version_ids']+=sum(x not in prior for x in ids)
            r=0;mass=0
            for v in sorted(snap.tree.mass[i] for i in local):
                if mass+v>budget:break
                r+=1;mass+=v
            if len(ids)>65536:r=0;ctr['gf_width_unsupported_dates']+=1
            for i in local:
                if i and snap.tree.mass[i]<=budget:eligible[h].add(snap.ids[i])
            vector=tuple(native.hashes[k] for k in ids);timelines[h].append(e,vector,r,reference=want[h-1] if h<=highest else ())
            if ids:previous_ids[h]=ids
            else:previous_ids.pop(h,None)
    H=max(height);levels=[timelines[h] for h in range(1,H+1)];sets=[eligible[h] for h in range(1,H+1)];fees={}
    for arm,factor in [('full',0),('moments',1),('moments',2),('moments',4),('literal',1),('hybrid',1),('hybrid',4),('blocks',1),('blocks',4),('all',1),('all',4)]:
        wire,metric=build(levels,height,sets,native.branch_rows,native.hashes.__getitem__,factor,arm=arm,identity=native.identity,maximum=budget,
                      mandatory_literal=[h for h,c in per_height.items() if c['gf_width_unsupported_dates']]);name=f'{arm}-{factor}';(store/name).write_bytes(wire)
        with Archive(store/name) as ar:
            worst=Counter()
            require(ar.identity==native.identity and ar.maximum==budget,'archive registered to a different source or budget')
            for e,gold in enumerate(expected):
                prior=ar.stats.copy();check=ar.bank(e);require(len(check)==len(gold),'invalid retrieved bank topology')
                current=ar.stats-prior;potential=sum(len(ref) for h,ref in enumerate(gold,1) if ar.coded(h))
                require(current['decoded_delta_words']<=factor*potential and current['complete_block_decoded_words']<=(1+factor)*potential,'full historical bank replay bound violated')
                for metric_name in ('payload_bytes','index_bytes','decoded_delta_words','field_vector_terms','complete_block_decoded_words'):
                    worst[metric_name]=max(worst[metric_name],current[metric_name])
                for h,(got,ref) in enumerate(zip(check,gold,strict=True),1):
                    require(got==ref if ar.coded(h) else not got,'historical layer changed its original bytes')
            metric['bank_recovery_reads']=dict(ar.stats);metric['worst_full_bank']=dict(worst)
            if arm in ('hybrid','literal','all'):
                for h in metric['literal_levels']:
                    for idx in sets[h-1]:require(ar.literal(idx)==native.hashes[idx],'different original native threshold digest')
            metric['all_epoch_read']=dict(ar.stats)
        fees[name]=metric
    for h in range(1,H+1):
        per_height[h].update(timelines[h].stats);per_height[h]['eligible_native_versions']=len(eligible[h]);per_height[h]['changed_bank_events']=len(timelines[h].events)
        stats.update(per_height[h])
    previous=json.loads((existing/'report.json').read_bytes())['bank'] if (existing/'report.json').exists() else {}
    report=dict(case=case,source_epochs=native.epochs,budget=budget,source_pinned_map_roots=[h.hex() for h in native.roots],
                compile_and_validate_seconds=perf_counter()-tic,full_existing=previous,unbounded_whole_stream=full_stream(existing),actual_coordinate_changes=stats,levels=per_height,
                arms=fees,source='Original signed raw Go/Sabre/Argon data and prior registered native VIndex maps. Index output policy is the existing local test operator.')
    if (existing/'projected.packet').exists():report['native_queries']=queries(case,store,existing,source,native,budget)
    (store/'report.json').write_text(json.dumps(report,indent=2)+'\n');persist(store);print(case,'archive bytes',[(k,d['file_bytes']) for k,d in fees.items()],flush=True)
    return report



def simultaneous(tree,limit,extra,archive):
    """Two disjoint protected siblings of different registered modes, when the real topology permits."""
    opened=tree.coverage(extra);s=tree.tree;parents={child:p for p in range(len(s.forks)) if s.forks[p] for child in (p+1,s.right[p])}
    possibilities=sorted((s.mass[p],p) for p in range(1,len(s.forks)) if p not in opened and s.forks[p] and s.mass[p]<limit)
    left=[p for _,p in possibilities if archive.coded(s.height[p])];right=[p for _,p in possibilities if not archive.coded(s.height[p])]
    for p in left:
        for q in right:
            if s.mass[p]+s.mass[q]>limit:break
            if parents[p]==parents[q] or not (s.end[p]<=q or s.end[q]<=p):continue
            return sorted(set(extra)|{tree.leaf(i)[0] for i in range(len(s.forks)) if not s.forks[i] and not p<=i<s.end[p] and not q<=i<s.end[q]})
    return None


def cold_check(packet,names,origin,verifier,operator,official):
    selector,t,rawroot,signed,root,wire,certified,windows=decode(packet)
    result,_=verify(root,names,wire,widths=selector_widths(selector))
    required=authenticate_raw(origin,t,rawroot,signed,verifier)
    with TemporaryDirectory(dir='/dev/shm') as work:counts=check_official(origin,Path(work),operator,official,t,rawroot,root,result,certified)
    matched=[]
    for key,a,b,last,rendered,proofs in windows:
        v=result.lookup(key);op=Opening(rendered[0],tuple(rendered[1]),rendered[2],tuple(rendered[3]),rendered[4]) if rendered is not None else None
        ps=verify_positions(v,0,t,a,b,last,op);require(list(ps)==[r[0] for r in proofs],'older complete posting output differs')
        for pos,body,siblings in proofs:verify_inclusion(t,pos,TreeHash.leaf(body),rawroot,tuple(siblings))
        matched.extend(ps)
    return dict(actual_signed_size=required,official_native_counts=counts,windows=len(windows),raw_results=len(matched))


def queries(case,directory,existing,source,plan,budget):
    if case=='go':dates=[f['Size'] for f in json.loads((Path('tmp/extended-vindex-pages-2026-11-24')/'all-multi-responses.json').read_bytes())]
    else:dates=json.loads((source.parent/'calendar').read_bytes())
    saved=decode((existing/'projected.packet').read_bytes());origin='go' if case in ('go','go49152') else case
    signed,held,operator,official=authority(case,dates);operator=operator.resolve();official=official.resolve()
    require(signed==saved[2] and saved[0]==dates[-1] and saved[3]==plan.roots[-1],'old signed source scope changed')
    names=decode((existing/'request').read_bytes());extra=[k for k,_,_ in saved[5]]
    original=MapArchive(existing,source,'rank-local',leaf_hashes=False,mapped=True,meter=False)
    gold=MapArchive(existing/'all-proper',source,'rank-local',leaf_hashes=False,mapped=True,meter=False)
    require(original.map.tables['digests'][1]==0,'private fork hashes available outside charged archive');out={}
    try:
        with Archive(directory/'moments-1') as bank,Archive(directory/'all-4') as mix:
            selector=mix.selector();widths=selector_widths(selector)
            for e in sorted({1,len(dates)//2+1,len(dates)}):
                tree=Original(original,e);panel=panels(tree,budget,extra)
                both=simultaneous(tree,budget,extra,mix)
                if both is not None:panel['two_modes']=both
                if e==len(dates):panel['signed_native']=names
                for family,qs in panel.items():
                    # Unregistered sparse cohorts deliberately use the ordinary fallback.
                    eager_words=read_bank(existing,e);eager,ordinary=tree.prove(qs,budget,eager_words)
                    bank.reset_stats();sparse,ss=tree.prove(qs,budget,bank.requested(e));require(sparse==eager,'sparse bank altered any original projected word')
                    mix.reset_stats();hybrid,hs=tree.prove(qs,budget,mix.requested(e),direct_hash=mix.literal)
                    ans,work=verify(plan.roots[e],qs,hybrid,widths=widths);pure,_=verify(plan.roots[e],qs,sparse)
                    require(hs['hidden_frontiers']==ss['hidden_frontiers'] and hs['visible_leaves']==ss['visible_leaves'],'literal/coded masks changed the original proof topology')
                    for k in qs[::max(1,len(qs)//7)]:
                        v,pr=ans.lookup(k,wire=True);verify_lookup(plan.roots[e],k,v,pr);true_v,true_pr,_=gold.lookup(e,k)
                        require((v,pr)==(true_v,true_pr)==pure.lookup(k,wire=True),'different old native value or point proof')
                    if family=='two_modes':
                        require(hs['projected_words']>0 and mix.stats['literal_hash_reads']>0,'the conditioned test did not really exercise both modes')
                        rejected=0
                        for i,val in enumerate(widths):
                            wrong=list(widths);wrong[i]=budget if val is None else None
                            try:verify(plan.roots[e],qs,hybrid,widths=wrong)
                            except ValueError:rejected+=1
                            if rejected:break
                        require(rejected>0,'altering a used mode did not invalidate the original native root')
                    row=dict(requests=len(qs),tested_wrong_registered_mode=(family=='two_modes'),full_body=len(eager),sparse_body=len(sparse),hybrid_body=len(hybrid),selector_bytes=len(selector),
                             sparse_sender=dict(ss),hybrid_sender=dict(hs),hybrid_receiver=dict(work),sparse_bank_reader=dict(bank.read_stats),mixed_bank_reader=dict(mix.read_stats))
                    if family=='signed_native':
                        require(eager==saved[4],'previous independently signed complete projection wire changed')
                        completed=encode([selector,*saved[:4],hybrid,*saved[5:]])
                        # Head, operator and requested windows are the same as the genuinely
                        # validated reference. Only the new explicitly counted selector and
                        # the NATIVE/projection choice inside its old witness are replaced.
                        key_check=config('go' if origin=='go' else 'sabre')[-1].resolve()
                        path=(directory/'mixed-complete.cbor').resolve();path.write_bytes(completed)
                        with TemporaryDirectory(dir='/dev/shm') as private:
                            cold=run([sys.executable,Path(__file__).resolve(),'detached',path,(existing/'request').resolve(),origin,key_check,operator,official],cwd=private,capture_output=True)
                        require(cold.returncode==0,'detached mixed source failed: '+cold.stderr.decode()[-900:]);receiver=json.loads(cold.stdout)
                        row['complete']=dict(**receiver,bytes=len(completed),zstd3=len(zstandard.ZstdCompressor(level=3).compress(completed)),
                                              original_projected_bytes=(existing/'projected.packet').stat().st_size)
                    out[f'{dates[e-1]}/{family}']=row
    finally:original.close();gold.close()
    return out

def tiny():
    rng=Random(913);cases=0
    for n in range(1,10):
        for _ in range(45):
            r=rng.randrange(1,7);q=rng.randrange(4);events=[]
            for i in range(n):
                sz=rng.randrange(1,r+3);full=bytes(32*r+1);delta=None if i==0 or rng.randrange(6)==0 else bytes(33*sz+1)
                events.append(Event(i,r,full,delta,sz))
            def fee(selected):
                used=0;size=0
                for i,e in enumerate(events):
                    if i in selected:used=0;size+=len(e.full)
                    else:
                        if e.delta is None:return None
                        used+=e.changes
                        if used>q*r:return None
                        size+=len(e.delta)
                return size
            choice=segment_plan(events,q);target=min(x for v in product((0,1),repeat=n-1) if (x:=fee({0,*[i for i,b in enumerate(v,1) if b]})) is not None)
            require(fee(choice)==target,'sliding minimum differs from all finite checkpoint placements');cases+=1
    z=zstandard.ZstdCompressor(level=9)
    blocks_tested=0
    for n in range(1,8):
        for factor in range(4):
            r=3;body=[bytes((i%2,))*96 if i%2 else rng.randbytes(96) for i in range(n)]
            events=[Event(i,r,varint(2*r)+v,None,1) for i,v in enumerate(body)]
            _,info=blocked_series(events,factor,n)
            def complete_cost(part):
                start=0;total=0
                for stop in [*part,n]:
                    size=stop-start
                    if size>factor+1:return None
                    words=b''.join(body[start:stop]);small=min(len(words),len(z.compress(words)))
                    total+=len(varint(2*r))+len(varint(size))+len(varint(small))+small;start=stop
                return total
            best=min(v for mask in product((0,1),repeat=n-1) if (v:=complete_cost([i for i,b in enumerate(mask,1) if b])) is not None)
            require(best==info['record_bytes'],'bounded complete-block partition was not byte-optimal');blocks_tested+=1
    # Includes changed lengths, exact cancellation across different dates, a
    # true move of a stable hash, and transitions to and from zero dimensions.
    word=lambda k:k.to_bytes(32,'little');rows=[((),0),((word(1),word(2),word(3)),2),((word(1),word(5),word(3)),2),((word(1),word(2),word(3)),2),
            ((word(4),word(1),word(2),word(3)),2),((),0),((word(9),),1)]
    with TemporaryDirectory(dir='/dev/shm') as directory:
        t=Timeline();refs=[]
        for e,(data,r) in enumerate(rows):
            ref=tuple(moments(range(len(data)),data,r));t.append(e,data,r,reference=ref);refs.append(ref)
        for q in (0,1,2,4):
            wire,_=build([t],[1]*len(rows),[{0}],1,lambda i:word(1),q,arm='moments');p=Path(directory)/str(q);p.write_bytes(wire)
            with Archive(p) as a:
                for e,expect in enumerate(refs):require(a.bank(e)==[expect],'incorrect width-change or moved snapshot rank')
            wire,_=build([t],[1]*len(rows),[{0}],1,lambda i:word(1),q,arm='blocks');p.write_bytes(wire)
            with Archive(p) as a:
                for e,expect in enumerate(refs):require(a.bank(e)==[expect],'incorrect complete-bank block')
    # A failed allocation/fixture cannot move the application's chronological cursor.
    retry=Timeline()
    try:retry.append(2,(word(1),),1,reference=(word(2),))
    except ValueError:pass
    else:raise ValueError('incorrect external bank accepted')
    require(retry.last_date==-1 and not retry.events and not retry.stats,'failed update left a partial history')
    retry.append(2,(word(1),),1,reference=(word(1),))
    try:selector_widths(b'MXH1'+bytes((1,1,128)))
    except ValueError:pass
    else:raise ValueError('unused private-selector bits accepted')
    print('exhaustive sparse schedules',cases,'complete-block schedules',blocks_tested,flush=True)


if __name__=='__main__':
    if sys.argv[1:2]==['detached']:
        print(json.dumps(cold_check(Path(sys.argv[2]).read_bytes(),decode(Path(sys.argv[3]).read_bytes()),*sys.argv[4:])));sys.exit(0)
    p=ArgumentParser(description=__doc__);p.add_argument('case',choices=('tiny','go','go49152','sabre','argon'));p.add_argument('budget',nargs='?',type=int,default=16);p.add_argument('--queries-only',action='store_true');a=p.parse_args()
    if a.case=='tiny':tiny()
    elif a.queries_only:retest(a.case,a.budget)
    else:compare_source(a.case,a.budget)
