"""Compare causal split-XOR, literal history and old-leaf regeneration on signed native Go and CT maps."""

from collections import Counter
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import process_time
import json

from check_causal_native_archive import authority,mapped
from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIBLINGS,CODEC,panels
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from live_vindex_release import LiveVIndex
from native_cluster_masks import GroupHistory
from native_mpt_projection import Original,path_only,verify
from native_split_history import SplitHistory,from_versions
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive,_Sections
from vindex_external_audit import VALUE,verify_lookup
from vindex_history import fold,leaf


AREA=Path('tmp/split-native-issued-2026-11-24')


def online(case,rows,dates,pins):
    _,trust,_,wasm,vm,_=config('go' if case in ('go','go49152') else 'sabre')
    index=LiveVIndex(split_checks=True,group_bits=8)
    saved=SplitHistory()
    groups=GroupHistory(8)
    state={}
    start=0
    with policy(vm,wasm,trust.policy) as project:
        for e,t in enumerate(dates,1):
            events=mapped(rows[start:t],project,start,None)
            updates=[]
            for name,ps in events.items():
                n,peaks=state.get(name,(0,[]))
                for p in ps:
                    j=n
                    value=leaf(p)
                    while j&1:
                        value=TreeHash.join(peaks.pop(),value)
                        j>>=1
                    peaks.append(value)
                    n+=1
                state[name]=n,peaks
                updates.append((name,VALUE.pack(0,0,n,fold(peaks))))
            require(index.publish(updates)==pins[e],'online split sums changed an old issued binding')
            saved.append(index.split_delta)
            groups.append(index.group_delta)
            start=t
    return saved,groups


def target_sets(tree,extra):
    names={i:tree.leaf(i)[0] for i,b in enumerate(tree.bits) if b is None}
    occupied=tree.coverage(extra)
    free=[i for i in range(1,len(tree.ids)) if i not in occupied]
    sets=panels(tree,16,extra)
    if free:
        big=max(free,key=lambda i:tree.tree.mass[i])
        sets['largest_one_hole']=sorted(set(extra).union(k for i,k in names.items() if not big<=i<tree.tree.end[big]))
    return sets


def assay(case):
    output=AREA/case
    output.mkdir(parents=True,exist_ok=True)
    source,dates,rows,_,_,size,pins=load(case)
    plan=NativePlan(source)
    oracle=from_versions(plan)
    bank,online_groups=online(case,rows,dates,pins)
    data=bank.save()
    require(data==oracle.save(),'original node histories and online split observations differ')
    (output/'split.bank').write_bytes(data)
    coded=SplitHistory.read(data)
    groups={}
    group_stats={}
    for width in (1,8,32):
        grouped_data=from_versions(plan,width=width).save()
        if width==8:
            require(grouped_data==online_groups.save(),'different online and retrospective connected split histories')
        (output/f'band-{width}.bank').write_bytes(grouped_data)
        groups[width]=GroupHistory.read(grouped_data)
        group_stats[width]=dict(bytes=len(grouped_data),words=sum(len(t) for t,_ in groups[width].series.values()))
    original_digests=set(plan.hashes[:plan.branch_rows])-set(pins)
    root_free=len(original_digests)
    all_versions=plan.branch_rows
    del plan,bank,oracle
    folder=SIBLINGS/f'{case}-16'
    db=Archive(folder,source,'rank-local',leaf_hashes=False,mapped=True,meter=False)
    full=Archive(folder/'all-proper',source,'rank-local',leaf_hashes=False,mapped=True,meter=False)
    small=_Sections(folder/'small-native',(b'VIsmall1',),mapped=True,meter=False)
    def threshold(idx):
        if idx>=db.j:
            return None
        j=small.rank('mask',idx)
        prior=small.rank('mask',idx-1) if idx else 0
        return small.digest('hashes',j-1) if j!=prior else None
    def literal(idx):
        return full._hash(idx) if idx<db.j else None
    template=decode((folder/'native.packet').read_bytes())
    extra=sorted(set(k for k,_,_ in template[5]).union(w[0] for w in template[6]))
    modes={'all_native':(literal,None),'eligible16':(threshold,None),'from_leaves':(None,None),
           'split_only':(None,coded.get),'split_race':(None,coded.get),'split_with_eligible16':(threshold,coded.get)}
    modes.update((f'band-{g}',(None,None)) for g in groups)
    sample={}
    try:
        for e in sorted({1,(len(dates)+1)//2,len(dates)}):
            # Geometry is a test-workload selector only. All timed producers start at their archive root.
            tree=Original(db,e)
            for family,asks in target_sets(tree,extra).items():
                metrics={}
                original=None
                for kind,(retained,split) in modes.items():
                    grouped=groups[int(kind[5:])] if kind.startswith('band-') else None
                    begin=process_time()
                    wire,gen=path_only(db,e,asks,cached=retained,parent_xor=split,largest=kind=='split_race',grouped=grouped)
                    sender=process_time()-begin
                    begin=process_time()
                    view,work=verify(pins[e],asks,wire)
                    reader=process_time()-begin
                    actual=[view.lookup(k) for k in asks]
                    if original is None:
                        original=wire,work,actual
                    baseline,standard,values=original
                    require(len(wire)==len(baseline)+gen['selector_bytes'] and work['native_forks']==standard['native_forks'] and
                            work['native_leaves']==standard['native_leaves'] and actual==values,
                            'different ordinary response size, native hash work or named result')
                    for k in asks[::max(1,len(asks)//11)]:
                        value,p=view.lookup(k,wire=True)
                        verify_lookup(pins[e],k,value,p)
                        require((value,p)==full.lookup(e,k)[:2],'non-original point after split unmasking')
                    m=dict(bytes=len(wire),sibling_words=gen['hidden_frontiers'],client_checks=work,
                           sender_work=gen,sender_cpu=sender,receiver_cpu=reader)
                    if kind=='band-1':
                        require(not gen['regenerated_forks'],'single-site archive recomputed a missing fork')
                    selected=(family=='largest_one_hole' and kind in ('all_native','split_only')
                              or family=='sparse' and kind=='band-8')
                    if e==len(dates) and selected:
                        if family=='largest_one_hole':
                            require(gen['hidden_frontiers']==1 and not gen['regenerated_forks'],'unexpected single-hole work')
                        pkg=list(template)
                        pkg[4]=wire
                        payload=encode(pkg)
                        (output/(kind+'.packet')).write_bytes(payload)
                        (output/(kind+'.request')).write_bytes(encode(asks))
                        _,_,pub,offline=authority(case,dates)
                        origin='go' if case in ('go','go49152') else case
                        go=config('go' if origin=='go' else 'sabre')[-1].resolve()
                        check=Path(__file__).with_name('check_signed_mpt_projection.py').resolve()
                        with TemporaryDirectory() as tmp:
                            path=Path(tmp)
                            (path/'packet').symlink_to((output/(kind+'.packet')).resolve())
                            (path/'request').symlink_to((output/(kind+'.request')).resolve())
                            result=run([sys.executable,check,'detached',origin,go,pub.resolve(),offline.resolve()],
                                       cwd=path,capture_output=True,check=True)
                        m['complete']=dict(json.loads(result.stdout),bytes=len(payload),zstd3=len(CODEC.compress(payload)))
                    metrics[kind]=m
                sample[f'{dates[e-1]}/{family}']=dict(queries=len(asks),methods=metrics)
    finally:
        db.close()
        full.close()
        small.close()
    report=dict(case=case,original_signed_size=size,raw_rows=len(rows),epochs=len(dates),split_bytes=len(data),
                changed_columns=sum(len(t) for t,_ in coded.series.values()),native_split_bits=len(coded.series),connected=group_stats,
                all_native_fork_versions=all_versions,distinct_fork_labels_after_free_roots=root_free,queries=sample,
                authority='Genuine original Go or CT signed source with approved chronological mapper and local signed VIndex output. Equal raw/point metadata and primitive leaf data. Held-key lists may be large, and native leaf hashing and all CPU are separate costs.')
    (output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,len(data),root_free,flush=True)


if __name__=='__main__':
    assay(sys.argv[1])
