"""Compare native AVL and occurrence-group controls on the same external originals and cold questions."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import process_time
from types import SimpleNamespace

import zstandard

import catalog_output_conditioned as raw_flat
from bench_split_native_service import opened
from catalog_splice_epoch import peak_sizes
from catalog_splice_storage import Archive as FlatArchive, Writer as FlatWriter, write_common
from check_catalog_splice_source import collect,raw_files
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
import full_avl_catalog_control as flat
import grouped_catalog_control as groups
import grouped_catalog_frontier as frontier
from grouped_catalog_storage import Archive as GroupArchive, Writer as GroupWriter
from ordered_catalog_receipt import digest,query_packet as flat_query,verify_query as flat_read
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_external_audit import SourceValues
from vindex_history import verify_raw_records


OUT=Path('tmp/grouped-catalogue-control-2026-11-25')
ZIP=zstandard.ZstdCompressor(level=3)
MODES=('avl-split','avl-runs','group-avl','group-median')


def detached(trust,request,wire):
    case,mode,mapper,pub=trust
    t,key,lo,hi,last=request
    msg,sig,cut,bodies,siblings=decode(wire)
    require(Ed25519().verify(pub,msg,sig),'unaccepted experimental issuer signature')
    tag,origin,layout,policy,old,raw,n,pins=decode(msg)
    require((tag,origin,layout,policy,old)==(b'CAT-local-release-01',case,mode,mapper,t) and
            len(pins)==(int(n!=0) if mode.startswith(b'single-') else len(peak_sizes(n))) and
            0<=lo<=hi<=t,'different original source or release')
    inner=decode(cut)[0] if cut else b''
    supplied=tuple(map(TreeHash.leaf,bodies))
    if inner==b'CAT-run1':
        from catalog_returned_runs import receive
        require(not mode.startswith(b'group-'),'unexpected grouped view for flat result runs')
        hits=receive(pins,key,lo,hi,last,cut,supplied)
    elif inner==b'CatOut01':
        require(not mode.startswith(b'group-'),'unexpected directory semantics for a flat witness')
        hits=raw_flat.read(pins,key,lo,hi,cut,latest=last,raw_digests=supplied)
    elif inner in (b'GrpCut01',b'GrpCut02'):
        require(mode.startswith(b'group-'),'unexpected directory semantics for a grouped witness')
        hits=frontier.read(pins,key,lo,hi,cut,latest=last,raw_digests=supplied if inner==b'GrpCut02' else None)
    else:
        func=groups.read_query if mode.startswith(b'group-') else flat_read
        hits=func(pins,key,lo,hi,cut,latest=last)
    require(len(hits)==len(bodies) and isinstance(siblings,bytes) and not len(siblings)%32 and
            all(h==TreeHash.leaf(row) for (_,h),row in zip(hits,bodies,strict=True)),'wrong original records')
    ps=tuple(p for p,_ in hits)
    if ps:
        verify_raw_records(t,raw,ps,tuple(bodies),tuple(siblings[k:k+32] for k in range(0,len(siblings),32)))
    else:
        require(not siblings,'extraneous empty-answer evidence')
    return ps


def arm(case,mode,data,base,folder,shared):
    rows,raw,dates,labels,verified,mapper,origin=data
    leaves,oracle,calendar,counts=base
    grouped=mode.startswith('group-')
    alg=mode.removeprefix('group-') if grouped else mode
    live=groups.Grouped(alg) if grouped else None
    store=GroupWriter(leaves) if grouped else FlatWriter(leaves)
    a=Ed25519()
    pub,secret=a.new_key()
    trust=[case.encode(),mode.encode(),mapper,pub]
    old=[]
    accepted=[]
    costs=Counter()
    audit=[]
    signed=[]
    at=0
    issuer_cpu=checker_cpu=0.0
    for date,n in calendar:
        start=process_time()
        if grouped:
            old,packet,work=live.publish(old,leaves[at:n],finished=store.catalogue)
            store.flush(live.posts)
            pins=[digest(p.tree) for p in old]
        else:
            old,packet,work=flat.publish(old,leaves[at:n],mode,finished=store.catalogue)
            pins=[digest(p) for p in old]
        issuer_cpu+=process_time()-start
        start=process_time()
        if grouped:
            accepted,replayed=groups.verify_grouped(at,accepted,oracle[at:n],packet,mode=alg,claimed=pins)
            require(all(work[k]==v for k,v in replayed.items() if not k.endswith('_evaluated')),'different detached grouped work')
            for k,v in replayed.items():
                if k.endswith('_evaluated'):
                    work['detached_'+k]=v
        else:
            accepted,joins=flat.verify(at,accepted,oracle[at:n],packet,mode,claimed=pins)
            require(joins==work['joins'],'different old standalone AVL replay')
        checker_cpu+=process_time()-start
        require(accepted==pins,'false shared checkpoint')
        msg=encode([b'CAT-local-release-01',*trust[:3],date,raw.at(date).root,n,pins])
        signed.append((msg,a.sign(secret,msg)))
        costs.update(work)
        costs['receipt_bytes']+=len(packet)
        costs['zstd_bytes']+=len(ZIP.compress(packet)) if packet else 0
        audit.append(packet)
        at=n
    ident=sha256(encode([trust[:3],[m for m,_ in signed]])).digest()
    file=folder/(mode+'.rows')
    sections=store.write(file,ident)
    require(sum(sections.values())==file.stat().st_size,'wrong native physical archive size')
    (folder/(mode+'.audit')).write_bytes(encode([trust,list(zip(signed,audit,strict=True))]))
    keys=[counts.most_common(1)[0][0],min(counts,key=lambda k:(counts[k],k)),
          min(counts,key=lambda k:(abs(counts[k]-3),k)),b'!!ats-splice-absent!!']
    selected=sorted({(len(dates)-1)*i//9 for i in range(10)})
    observed=Counter()
    examples=[]
    with ExitStack() as stack:
        source=opened(stack,SourceValues(folder,existing=True))
        rawword=lambda p:source.subroot(p,1)
        bank=opened(stack,GroupArchive(folder/'common',file,ident,rawword) if grouped else
                    FlatArchive(folder/'common',file,ident,raw_digest=rawword))
        for epoch in selected:
            t,n=calendar[epoch]
            for key in dict.fromkeys(keys):
                for lo,hi,last in [(0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)]:
                    q=bank.query()
                    timer=process_time()
                    peaks=q.peaks(n)
                    if grouped:
                        cut=groups.query_packet(peaks,key,lo,hi,latest=last,posting_at=lambda v:v.posting)
                        observed['directory_nodes_read']+=len(q.nodes)
                        observed['posting_nodes_read']+=len(q.posts)
                    else:
                        cut=flat_query(peaks,key,lo,hi,latest=last)
                        observed['directory_nodes_read']+=len(q.objects)
                    observed['catalogue_sender_us']+=int(1e6*(process_time()-timer))
                    ps=tuple(p for p in range(lo,hi) if key in labels[p])
                    if last:
                        ps=ps[-1:]
                    bodies=[source.rows(p) for p in ps]
                    oldraw=SimpleNamespace(n=t,root=raw.at(t).root,subroot=source.subroot)
                    sides=raw_sides(oldraw,ps,dict(zip(ps,bodies,strict=True))) if ps else b''
                    req=[t,key,lo,hi,last]
                    wire=encode([*signed[epoch],cut,bodies,sides])
                    require(detached(trust,req,wire)==ps,'incorrect old original keyed answer')
                    observed.update(queries=1,returned=len(ps),raw_body_bytes=sum(map(len,bodies)),raw_side_bytes=len(sides),
                                    catalogue_wire=len(cut),complete_bytes=len(wire),complete_zstd_bytes=len(ZIP.compress(wire)))
                    tariffs=[len(ZIP.compress(wire))]
                    if grouped:
                        smaller=frontier.query(peaks,key,lo,hi,latest=last,posting_at=lambda v:v.posting)
                        fixed=encode([*signed[epoch],smaller,bodies,sides])
                        require(detached(trust,req,fixed)==ps,'wrong minimal native posting frontier')
                        observed.update(minimal_catalogue_bytes=len(smaller),minimal_complete_zstd=len(ZIP.compress(fixed)))
                        tariffs.append(len(ZIP.compress(fixed)))
                        derived=frontier.query(peaks,key,lo,hi,latest=last,posting_at=lambda v:v.posting,external_atoms=True)
                    else:
                        derived=raw_flat.query(peaks,key,lo,hi,ps[0] if last and ps else None,tuple(map(TreeHash.leaf,bodies)))
                    best=encode([*signed[epoch],derived,bodies,sides])
                    require(detached(trust,req,best)==ps,'output-derived native posting differs')
                    tariffs.append(len(ZIP.compress(best)))
                    observed.update(output_catalogue_bytes=len(derived),output_complete_zstd=len(ZIP.compress(best)),
                                    minimum_complete_zstd=min(tariffs))
                    if epoch==selected[-1] and key in (keys[2],keys[3]) and (lo,hi,last)==(0,t,False):
                        examples.append([req,best])
    fixture=folder/(mode+'.client')
    fixture.write_bytes(encode([trust,examples]))
    checked=json.loads(subprocess.check_output([sys.executable,__file__,'--client',fixture]))
    require(checked==[counts[keys[2]],0],'standalone historical reader failed')
    if grouped:
        structure=dict(dir_branches=len(store.dups['n']),dir_leaves=store.native_leaves+len(store.ldkeys),
                       inferred_source_leaves=store.native_leaves,stored_merged_groups=len(store.ldkeys),
                       posting_branches=len(store.pups['count']),posting_atoms=len(store.pid)-len(store.pups['count']))
        shared_posts=costs['posting_atoms_evaluated']+costs['posting_joins_evaluated']
        detached_posts=costs['detached_posting_atoms_evaluated']+costs['detached_posting_joins_evaluated']
        # One native NP hash and one reference binding per distinct posting input;
        # each directory branch additionally hashes its range/height header.
        direct_sha=costs['directory_leaf_hashes']+2*costs['directory_joins']
        crypto=dict(publisher_native_sha=direct_sha+2*shared_posts,
                    detached_native_sha=direct_sha+2*detached_posts+costs['old_directory_frontier']+
                        2*costs['old_directory_splits']+costs['old_posting_refs'],
                    publisher_NP_sha256_blocks=costs['posting_atoms_evaluated']+3*costs['posting_joins_evaluated'],
                    publisher_ref_binding_sha256_blocks=2*shared_posts)
    else:
        structure=dict(dir_branches=len(store.a),dir_leaves=len(leaves))
        new_sha=len(leaves)+2*costs['joins']
        crypto=dict(publisher_native_sha=new_sha,detached_native_sha=new_sha+costs['old_pieces']+2*costs['old_splits'])
    return dict(mode=mode,source=case,occurrences=len(leaves),distinct_names=len(counts),original_issuances=len(calendar),
      auxiliary_bytes=file.stat().st_size,sections=sections,retained=structure,hash_accounting=crypto,shared_input_files=shared[0],
      shared_leaf_addressing=shared[1],directory_with_source_bytes=sum(shared)+file.stat().st_size,
      issuer_cpu=issuer_cpu,checker_cpu=checker_cpu,audits=dict(costs),all_certificates_zstd=len(ZIP.compress(encode(audit))),
      signed_clock_bytes=sum(len(m)+len(z) for m,z in signed),matched=dict(observed),detached=checked,external_source=origin)


def run(case,modes):
    data=collect(case)
    rows,raw,dates,labels,verified,_,_=data
    folder=OUT/case
    folder.mkdir(parents=True,exist_ok=True)
    values=[TreeHash.leaf(r) for r in rows]
    shared_raw=raw_files(folder,rows,values,raw.at(len(rows)).root)
    def normalize(names):
        return [leaf(k,p,values[p]) for p,ks in enumerate(names) for k in sorted(set(ks))]
    leaves,oracle=normalize(labels),normalize(verified)
    counts=Counter(v.head.lo[0] for v in leaves)
    ends=[0]
    for ks in labels:
        ends.append(ends[-1]+len(set(ks)))
    calendar=[(t,ends[t]) for t in dates]
    common=sum(write_common(folder/'common',leaves,values,calendar,embed_raw=False).values())
    for mode in modes:
        info=arm(case,mode,data,(leaves,oracle,calendar,counts),folder,(shared_raw,common))
        (folder/(mode+'.json')).write_text(json.dumps(info,indent=2)+'\n')
        print(case,mode,info['auxiliary_bytes'],info['audits']['receipt_bytes'],info['matched']['complete_zstd_bytes'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--case',choices=('go144','sabre464','go','go49152','sabre','argon'))
    p.add_argument('--modes',choices=MODES,nargs='+',default=MODES)
    p.add_argument('--client',type=Path)
    a=p.parse_args()
    if a.client:
        trust,examples=decode(a.client.read_bytes())
        print(json.dumps([len(detached(trust,q,w)) for q,w in examples]))
    else:
        require(a.case is not None,'missing source')
        run(a.case,a.modes)
