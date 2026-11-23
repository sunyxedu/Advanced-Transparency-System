"""Compare public original-name routing and complete native old-root queries on signed Go and CT log histories."""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from checkpoint_service import State
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport
from named_prefix_patricia import Archive, Layout, LEXICAL, Packed
import named_patricia_source as source
import nested_binary_control as typed
from packed_digit_runs import require
from source_public_sample import load
import shared_manifest_source as carry
import single_posting_merkle as native


AREA = Path('tmp/named-prefix-patricia-2026-11-23')
CASES = Path('tmp/checkpoint-boundaries-2026-11-19')
EXISTING = Path('tmp/bulk-patricia-history-2026-11-23')
CT = Path('tmp/cohort-discovery-2026-11-23/ct')
POLICIES = (0,4,16,32,LEXICAL)


def inputs(case,n):
    is_go = case == 'go'; prefix = 'go49152' if is_go else 'sabre8192' if case=='sabre' else 'argon24576'
    verify_source = Path('tmp/streaming-source-2026-11-19/public-go') if is_go else Path(__file__).with_name('ct_public_prefix.py').resolve()
    sample = load((CASES/(prefix+'.json')).read_bytes(),verify_source,None if is_go else case)
    _,trust,_,wasm,vm,_ = config('go' if is_go else 'sabre')
    require(sample.base==0 and 0<n<=sample.end and sha256(wasm.read_bytes()).digest()==trust.policy,'different original sample or policy')
    rows = sample.rows[:n]; names = []; before=perf_counter()
    with policy(vm,wasm,trust.policy) as mapper:
        for p in range(0,n,128): names.extend(mapper(rows[p:p+128]))
    require(len(names)==n,'different chronological mapper extent')
    return rows,names,[TreeHash.leaf(v) for v in rows],sample,trust,perf_counter()-before


def calendar(case,n,width):
    if width == 0:
        if case=='go' and n==49152: return caps.decode((EXISTING/'go49152/dates').read_bytes())
        return [v for v in ((16,20,128,144) if case=='go' else (8,16,56,128,256,464)) if v<=n]
    dates=set(range(width,n+1,width))|{n}
    if case=='sabre': dates.update(v for v in (8,16,56,128,256,464) if v<=n)
    return sorted(dates)


def trace(names, leaves, sample, trust, dates):
    start=0; seen=set(); facts=[]; frames=[]; updates=[]; parts=defaultdict(list); views=[State(0,TreeHash.empty,native.EMPTY)]
    bank=typed.Archive(joint_only=True)
    for end in dates:
        slab=names[start:end]; m, nodes=manifest.from_leaves(trust.policy,start,leaves[start:end],slab)
        paths,_,_=bank.add(nodes,referenced_cut=True); require(not paths,'different native directory input')
        groups=[]
        for name, (key,ref) in zip(sorted({k for group in slab for k in group}),m.rows,strict=True):
            require(route(name)==key,'original manifest has different public name order')
            if key not in seen: facts.append(name);seen.add(key)
            p=bank.ends[key].top; groups.append((name,key,typed.head(p.item)));parts[name].append((len(views),p))
        updates.append(groups);frames.append(m);views.append(State(end,sample.tree.at(end).root,bank.joint.root));start=end
    return frames,updates,views,parts,facts


def verify_queries(arc, held_roots, rows, labels, dates, source_tree, views, parts, updates):
    positions=defaultdict(list)
    for i,items in enumerate(labels):
        for key in set(items):positions[key].append(i)
    common=max(positions,key=lambda k:(len(positions[k]),k));all_names=sorted(positions); rng=Random(9162+len(rows))
    absent=b'not-registered-in-NP-test'; require(absent not in positions,'test sentinel occurs in original log')
    totals=Counter(); checksum=sha256();proof_hash=sha256(); max_links=0
    for e,n in enumerate([0,*dates]):
        require(arc.root(e)==held_roots[e],'cold archive changed an independently held historical head')
        touched=updates[e-1] if e else []
        witness_key=rng.choice(touched)[0] if touched else common
        near_absent=witness_key+b'~np' if len(witness_key)<1020 else absent
        if near_absent in positions: near_absent=absent
        records=[(common,True),(witness_key,False),(rng.choice(all_names),True),(near_absent,False)]
        for j,(key,latest) in enumerate(records):
            stop=max(0,n-1) if j==2 else n; low=max(0,stop-16); high=stop
            q=(key,stop,source_tree.at(stop).root,low,high,latest)
            hist=parts.get(key,()); off=bisect_right(hist,e,key=lambda v:v[0]); pt=hist[off-1][1] if off else None
            packet=source.response(arc,e,q,pt,source_tree.at(n),rows); match=source.read(arc.layout,held_roots[e],views[e],q,packet)
            idx=positions[key]; lo,hi=bisect_left(idx,low),bisect_left(idx,high); selected=idx[lo:hi]
            if latest: selected=selected[-1:]
            require(match==tuple((i,rows[i]) for i in selected),'wrong genuine historical postings or absence')
            proof=caps.decode(packet)[0]; depth=int.from_bytes(proof[81:83],'big') if proof!=b'\0' else 0
            totals.update(queries=1,positions=len(match),wire_bytes=len(packet),path_bytes=len(proof),opened_path_nodes=depth)
            max_links=max(max_links,depth);checksum.update(caps.encode(match));proof_hash.update(packet)
    return dict(totals,max_query_path=max_links,answer_sha256=checksum.hexdigest(),wire_sha256=proof_hash.hexdigest())


def shape(archive):
    root=archive.roots[-1]; degrees=Counter();stack=[(root,0)] if root else []
    while stack:
        p,h=stack.pop();v=archive.nodes[p]
        if v.head is None:stack.extend(((v.left,h+1),(v.right,h+1)))
        else:degrees[h]+=1
    items=sum(degrees.values());val=sum(k*v for k,v in degrees.items())
    return dict(max_depth=max(degrees,default=0),mean_depth=val/items if items else 0,histogram=dict(sorted(degrees.items())))


def source_small(case,n,trust,frames,facts,result,roots):
    from original_extension_indexes import build_case
    sealed=build_case(case,n); actual=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(frames))/'source.receipt'
    corpus=carry.from_binary_job(trust,sealed.ordinary.job()[0]); require(list(corpus)==frames,'different genuine cumulative original manifests')
    normalized=carry.encode(frames); forms={}
    for r in POLICIES:
        data=[b'NPsrc001',actual.read_bytes(),sealed.signature,normalized,facts if r else []]
        arc,old=source.authorize(Layout(r),trust,sealed.host,sealed.notes,caps.encode(data))
        require([arc.root(i) for i in range(len(old))]==roots[r] and list(old)==sealed.views['ordinary'],'different learned name root or original BI cut')
        if r in (0,4): forms[r]=len(best_transport(data)[0])
    # Obtain the prefix roots independently, before any future original normalized group is given to the verifier.
    early_epoch = 2; early_size = 20 if case == 'go' else 16
    physical = Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(early_epoch)/'source.receipt'
    prior_sig = Path('tmp/causal-cochange-origin-2026-11-23')/(case+str(early_size))/'early.signature'
    if not prior_sig.exists(): prior_sig = Path('tmp/horizon-projection-2026-11-21')/case/'signed-head'
    prefix = frames[:early_epoch]
    distinct = len({k for m in prefix for k,_ in m.rows})
    require(sum(m.count for m in prefix) == early_size, 'expected an independently issued smaller raw horizon')
    early_signal = caps.decode(prior_sig.read_bytes()); short_sizes = {}
    for r in POLICIES:
        packet = [b'NPsrc001',physical.read_bytes(),early_signal,carry.encode(prefix),facts[:distinct] if r else []]
        early, before = source.authorize(Layout(r),trust,sealed.host,sealed.notes,caps.encode(packet))
        require(before[-1].size == early_size and [early.root(i) for i in range(early_epoch+1)] == roots[r][:early_epoch+1],
                'later original names affected a strictly earlier authenticated layout')
        if r in (0,4): short_sizes[r] = len(best_transport(packet)[0])
    result.update(earlier_independent_raw_end=early_size, earlier_source_sha256=sha256(physical.read_bytes()).hexdigest(),
                  earlier_name_count=distinct, earlier_original_wire=short_sizes[0], earlier_named_wire=short_sizes[4])
    if facts:
        wrong=[b'NPsrc001',actual.read_bytes(),sealed.signature,normalized,[b'wrong-native-name-binding',*facts[1:]]]
        try: source.authorize(Layout(4),trust,sealed.host,sealed.notes,caps.encode(wrong))
        except ValueError: pass
        else: raise AssertionError('accepted false original name attachment')
    result.update(stock_complete_original_epochs=len(frames),stock_sized_original=sealed.sources['ordinary'][1].state.size,
                  stock_raw_source_bytes=actual.stat().st_size,original_normalized_bytes=len(normalized),
                  source_replay_wire_without_names=forms[0],source_replay_wire_with_names=forms[4],changed_name_rejected=True)


def release_differences(methods):
    reference = [row[0] for row in methods['0']['per_release']]
    for item in methods.values():
        diff = [pair[0]-old for pair,old in zip(item['per_release'],reference,strict=True)]
        item['against_hash_route'] = dict(fewer_epochs=sum(x<0 for x in diff),equal_epochs=diff.count(0),
                                          more_epochs=sum(x>0 for x in diff),gross_branches_avoided=-sum(min(0,x) for x in diff),
                                          gross_extra_branches=sum(max(0,x) for x in diff),
                                          largest_single_release_reduction=-min([0,*diff]),largest_single_release_increase=max([0,*diff]))


def compare(case,n,widths):
    rows,names,leaves,sample,trust,mapper_seconds=inputs(case,n);target=AREA/(case+str(n));target.mkdir(exist_ok=True,parents=True)
    document=dict(raw=n,raw_bytes=sum(map(len,rows)),fully_verified_operator_size=sample.signed_size,mapper_sha256=trust.policy.hex(),
                  signed_prefix=sample.tree.at(n).root.hex(),mapper_seconds=mapper_seconds,calendars={})
    for width in widths:
        dates=calendar(case,n,width);start=perf_counter();frames,updates,views,parts,facts=trace(names,leaves,sample,trust,dates)
        trace_seconds=perf_counter()-start;occ=sum(len(set(group)) for group in names);bundle=caps.encode(facts)
        root_hashes = {}; per={}; source_trace=sha256();route_ids={k:i for i,k in enumerate(sorted({k for g in updates for _,k,_ in g}))}
        changed=[[route_ids[k] for _,k,_ in step] for step in updates]
        if (CT/(case+str(n))/f'updates-{width}.json').is_file():
            require(changed==json.loads((CT/(case+str(n))/f'updates-{width}.json').read_bytes()),'dated source updates differ from cohort experiment')
        for s in views:source_trace.update(s.raw+s.mapping)
        summary=dict(releases=len(dates),keys=len(facts),occurrences=occ,leaf_changes=sum(map(len,updates)),
                     original_trace_seconds=trace_seconds,original_raw_plus_native_map_stream_sha256=source_trace.hexdigest(),
                     first_names_literal_bytes=sum(map(len,facts)),first_names_packet_bytes=len(bundle),
                     first_name_route_sha_compressions=sum((len(name)+8+9+63)//64 for name in facts),
                     first_names_transport_bytes=len(best_transport(facts)[0]),methods=per)
        for r in POLICIES:
            arc=Archive(Layout(r));begin=perf_counter();epoch_hashes=[];differences=[]
            for e,edits in enumerate(updates,1):
                before=(arc.branches,arc.leaves)
                batch=edits if r else ((None,k,head) for _,k,head in edits)
                epoch_hashes.append(arc.append(batch));differences.append([arc.branches-before[0],arc.leaves-before[1]])
            work=perf_counter()-begin;root_hashes[r]=[native.EMPTY,*epoch_hashes]
            if not r:
                require(root_hashes[r]==[v.mapping for v in views],'conventional hash-only Patricia changed a native historical root')
                archived=EXISTING/(case+str(n))/'archive-native/roots'
                if width==0 and archived.exists():
                    from bulk_patricia_timelines import ROOT,records
                    require(root_hashes[r]==[digest for _,digest in records(archived,ROOT)],'different external canonical bulk archive')
            key='lex' if r==LEXICAL else str(r); archive_file=target/f'{width}-{key}.directory'
            with archive_file.open('wb') as out: storage=arc.packed(out)
            geometry=shape(arc); terminal=arc.root(len(dates)); leaves_made=arc.leaves; branches_made=arc.branches
            require(archive_file.stat().st_size==storage['archive_bytes'],'wrong packed directory size')
            del arc
            with archive_file.open('rb') as file:
                cold=Packed(file);practical=verify_queries(cold,root_hashes[r],rows,names,dates,sample.tree,views,parts,updates)
                practical['archive_field_reads']=cold.reads
            per[key]=dict(leaf_hashes=leaves_made,branch_hashes=branches_made,total_directory_sha=leaves_made+branches_made,
                       directory_compressions=2*(leaves_made+branches_made),directory_seconds=work,terminal=terminal.hex(),
                       all_head_sha256=sha256(b''.join(epoch_hashes)).hexdigest(),final_shape=geometry,per_release=differences,old_queries=practical,**storage)
            require(per[key]['distinct_hashes']==leaves_made+branches_made,'duplicate changed native hashes')
            if r:require(practical['answer_sha256']==per['0']['old_queries']['answer_sha256'],'layout changed original window semantics')
            print(case,n,width,key,leaves_made,branches_made,per[key]['archive_bytes'],per[key]['final_shape']['max_depth'],flush=True)
        release_differences(per)
        if width==0 and n in (144,464):source_small(case,n,trust,frames,facts,summary,root_hashes)
        document['calendars'][width]=summary;(target/'results.json').write_text(json.dumps(document,indent=2)+'\n')
    return document


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre','argon'));p.add_argument('n',type=int)
    p.add_argument('--width',nargs='+',type=int,default=[0]);a=p.parse_args();compare(a.case,a.n,a.width)
