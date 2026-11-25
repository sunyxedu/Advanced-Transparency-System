"""Generate and independently cold-verify an ordered peak receipt from an original standalone prefix."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace

import checkpoint_manifest as manifests
from catalog_splice_epoch import peak_sizes,untouched
from check_causal_cochange_origin import cuts,location,physical,public,raw_prefix
from check_ct_certified_service import policy
from check_flat_sorted_source import env
from check_extension_crossover import brotli_bytes
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from external_prefix_caps import decode,encode
import fork_checkpoint
from issued_catalog_splice import publish
from monotone_graph import Reader
from ordered_catalog_receipt import digest,query_packet,verify_query
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_genesis as genesis
import shared_window_genesis_head as raw_head


ROOT=Path('tmp').resolve()
AREA=ROOT/'ordered-catalog-source-2026-11-25'
PROGRAM=AREA/'approved/ordered_catalog_source.bin'
ID=AREA/'approved/ordered_catalog_source.id'
HOST=ROOT/'ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'


def field(data):
    return pack('>I',len(data))+data


def shape(node,origin,data,spots):
    todo=[(node,False)]
    while todo:
        item,done=todo.pop()
        if done:
            data.append(1)
        elif item.left is None:
            data.append(0)
            spots.append(len(data))
            data.extend(pack('>I',origin[item.head.lo]))
        else:
            todo.extend(((item,True),(item.right,False),(item.left,False)))


def prepare(case,end=None):
    _,trust,wasm,driver,notes=public(case)
    evidence_tree=None
    if end is None or end==cuts(case)[-1]:
        raw,_=raw_prefix(case)
        signed=decode((location(case)/'early.signature').read_bytes())
        dates=cuts(case)
        parent=physical(case)
    else:
        from original_extension_indexes import build_case
        require(case=='sabre' and end==464,'unregistered larger original source horizon')
        extended=build_case(case,end)
        dates=tuple(v.size for v in extended.views['ordinary'][1:])
        parent=ROOT/'large-original-source-2026-11-22'/case/str(end)/'published'/str(len(dates))/'source.receipt'
        raw=extended.raw
        signed=extended.signature
        evidence_tree=extended.tree
        require(dates[-1]==end and len(raw)==end and extended.trust==trust,'different original application authority')
    prior=verified_journal(HOST,trust.raw_image.hex(),parent)
    job=bytearray(b'OCinput1'+trust.raw_image+field(prior))
    expected=bytearray(b'OCcat001'+trust.raw_image+trust.policy+sha256(prior).digest()+pack('>I',len(dates)))
    tree=Directory(TreeHash,True)
    labels,all_occ,stages,heads=[],[],[],[]
    raw_offsets,name_offsets,program_ids=[],[],[]
    peaks=[]
    base=0
    chain=fork_checkpoint.EMPTY_CHAIN
    with policy(driver,wasm,trust.policy) as engine:
        for n in dates:
            rows=raw[base:n]
            classified=engine(rows)
            labels.extend(classified)
            manifest,_=manifests.make(trust.policy,base,rows,classified)
            chain=fork_checkpoint.append(chain,manifest.statement())
            additions=[]
            job.extend(pack('>I',len(rows)))
            for p,(row,names) in enumerate(zip(rows,classified,strict=True),base):
                hashed=TreeHash.leaf(row)
                tree.append_leaf(hashed)
                keys=sorted(set(names))
                raw_offsets.append((len(keys),len(job)))
                job.extend(hashed+pack('>I',len(keys)))
                for key in keys:
                    name_offsets.append(len(job)+4)
                    job.extend(field(key))
                    additions.append(leaf(key,p,hashed))
            nprev=len(all_occ)
            old=list(peaks)
            all_occ.extend(additions)
            peaks,_,work=publish(old,additions,'published-splice')
            keep=untouched(nprev,len(additions))
            start=sum(v.head.n for v in peaks[:keep])
            for node in peaks[keep:]:
                items=all_occ[start:start+node.head.n]
                indices={v.head.lo:i for i,v in enumerate(items)}
                require(len(indices)==node.head.n,'duplicate chronological occurrence')
                local=[]
                shape(node,indices,job,local)
                program_ids.append(local)
                start+=node.head.n
            require(start==len(all_occ) and [x.head.n for x in peaks]==peak_sizes(len(all_occ)),
                    'incomplete chronological native forest')
            expected.extend(pack('>Q',n)+tree.root()+chain+pack('>QI',len(all_occ),len(peaks)))
            for v in peaks:
                expected.extend(pack('>Q',v.head.n)+digest(v))
            stages.append(dict(size=n,occurrences=len(all_occ),fresh=len(additions),keys=len(set(k for group in classified for k in group)),
                               old_peaks=[v.head.n for v in old],new_peaks=[v.head.n for v in peaks],
                               native_roots=[digest(v).hex() for v in peaks],planner=work))
            heads.append(peaks)
            base=n
    require(prior==fork_checkpoint.source_journal(trust.policy,base,len(dates),chain),'different actual original CPCARRY1')
    external,_=signed_link(trust.origin,signed,SimpleNamespace(size=base,raw=tree.root()),notes)
    return SimpleNamespace(trust=trust,wasm=wasm,driver=driver,notes=notes,raw=raw,labels=labels,signed=signed,
                           tree=tree,prior=prior,job=bytes(job),expected=bytes(expected),heads=heads,stages=stages,
                           external=external,raw_offsets=raw_offsets,name_offsets=name_offsets,program_ids=program_ids,
                           parent=parent,dates=dates,evidence_tree=tree if evidence_tree is None else evidence_tree)


def read_journal(data,trust,signed,notes,*,compact=False):
    r=Reader(data)
    rule=trust.rules()
    require(trust.parts[2]==2 and rule.initial_vm==fork_checkpoint.EMPTY_CHAIN,
            'different original cumulative state-machine contract')
    require(r.take(8)==b'OCcat001' and r.take(32)==trust.raw_image and r.take(32)==trust.policy,
            'unapproved original source or policy')
    prior=r.take(32)
    epochs=r.number(4)
    require(0<epochs<rule.stride,'invalid source publication count')
    old_size=old_events=0
    views=[]
    for _ in range(epochs):
        n,h,chain,events=r.number(8),r.take(32),r.take(32),r.number(8)
        count=r.number(4)
        require(old_size<n and old_events<=events and count==events.bit_count(),'untrue native peak geometry')
        table=[(r.number(8),r.take(32)) for _ in range(count)]
        require([v for v,_ in table]==peak_sizes(events),'noncanonical ordered peak cover')
        views.append((n,h,table))
        old_size,old_events=n,events
    r.done()
    require(prior==sha256(fork_checkpoint.source_journal(trust.policy,n,epochs,chain)).digest(),
            'different original CPCARRY journal attachment')
    if compact:
        external,_=raw_head.read_digest(trust.origin,n,h,signed,notes)
    else:
        external,_=signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=h),notes)
    return views,external


def receive(case,query,wire):
    _,trust,_,_,notes=public(case)
    tag,receipt,signed,evidence,bodies=wire
    require(tag in (b'OCcold01',b'OCcold02'),'wrong ordered catalogue service')
    with TemporaryDirectory() as directory:
        file=Path(directory)/'certificate'
        file.write_bytes(receipt)
        journal=verified_journal(HOST,ID.read_text().strip(),file)
    views,external=read_journal(journal,trust,signed,notes,compact=tag==b'OCcold02')
    epoch,n,pin,key,lo,hi,latest=query
    require(0<epoch<=len(views) and views[epoch-1][:2]==(n,pin) and 0<=lo<=hi<=n,'wrong requested historical raw cutoff')
    hits=verify_query([v for _,v in views[epoch-1][2]],key,lo,hi,evidence,latest=latest)
    require(len(hits)==len(bodies) and all(TreeHash.leaf(body)==h for (_,h),body in zip(hits,bodies,strict=True)),
            'wrong complete requested raw records')
    return [external,[[p,body] for (p,_),body in zip(hits,bodies,strict=True)]]


def run_host(args,log,threads,*,okay=True):
    start=perf_counter()
    with log.open('wb') as writer:
        p=subprocess.run([HOST,*args],stdout=writer,stderr=subprocess.STDOUT,env=env(ROOT,threads))
    elapsed=perf_counter()-start
    require((p.returncode==0)==okay,'unexpected stock tool result: '+str(log))
    return dict(wall_seconds=elapsed,returncode=p.returncode,output=log.read_text(errors='replace')[-1300:])


def full_replay(case,baseline,expected):
    _,trust,wasm,driver,notes=public(case)
    dates=tuple(row[0] for row in expected)
    link,raw,_=genesis.unpack(baseline,dates[-1])
    tree=Directory(TreeHash,True)
    for row in raw:
        tree.append_leaf(TreeHash.leaf(row))
    signed,_,_=raw_head.read(trust.origin,tree.at(len(raw)),link,notes)
    base=0
    peaks=[]
    verified=[]
    with policy(driver,wasm,trust.policy) as engine:
        for stop in dates:
            labels=engine(raw[base:stop])
            incoming=[leaf(k,p,TreeHash.leaf(raw[p])) for p,names in enumerate(labels,base) for k in sorted(set(names))]
            peaks,_,_=publish(peaks,incoming,'published-splice')
            verified.append((stop,tree.at(stop).root,[(v.head.n,digest(v)) for v in peaks]))
            base=stop
    require(verified==expected,'raw-only source replay changed a publicly attested original peak')
    return signed


def compressed_sizes(data):
    import zstandard
    return dict(plain=len(data),zstd3=len(zstandard.ZstdCompressor(level=3).compress(data)),
                zstd19=len(zstandard.ZstdCompressor(level=19).compress(data)),
                brotli11=len(brotli_bytes(data,compress=True)))


def catalogue_work(data):
    """Separate honest planner reuse from the exact source guest's checked SHA terms."""
    visits=peaks=0
    for stage in data.stages:
        old,new=stage['old_peaks'],stage['new_peaks']
        kept=0
        while kept<min(len(old),len(new)) and old[kept]==new[kept]:
            kept+=1
        visits+=sum(new[kept:])
        peaks+=len(new)-kept
    return dict(rebuilt_peaks=peaks,ordered_leaf_visits=visits,ordered_internal_joins=visits-peaks,
                ats_domain_hashes=3*visits-2*peaks,total_native_occurrences=sum(len(set(x)) for x in data.labels),
                key_bytes_over_true_occurrences=sum(len(k) for row in data.labels for k in set(row)),
                original_planner_old_expansions=sum(s['planner']['old_splits'] for s in data.stages),
                original_planner_new_connectors=sum(s['planner']['joins'] for s in data.stages),
                cumulative_input_bytes=len(data.job),public_journal_bytes=len(data.expected))


def run(case,action,threads,end=None):
    data=prepare(case,end)
    folder=AREA/(case+str(data.dates[-1]))
    folder.mkdir(parents=True,exist_ok=True)
    for name,blob in [('input',data.job),('expected',data.expected)]:
        path=folder/name
        if path.exists():
            require(path.read_bytes()==blob,'different prior prepared source material')
        else:
            path.write_bytes(blob)
    if action=='prepare':
        (folder/'stages.json').write_text(json.dumps(data.stages,indent=2)+'\n')
        print(json.dumps(dict(input=len(data.job),journal=len(data.expected),source_size=data.external,stages=data.stages)),flush=True)
        return
    before=[PROGRAM,folder/'input']
    if action=='execute':
        meta=run_host(['execute',*before,folder/'executed',data.parent],folder/'execute.log',threads)
        require((folder/'executed').read_bytes()==data.expected,'guest differs from original published-splice heads')
        changes={}
        for kind,at in [('raw',min(data.raw_offsets)[1]),('name',data.name_offsets[0])]:
            b=bytearray(data.job);b[at]^=1;changes[kind]=b
        b=bytearray(data.job)
        spot=next(v for v in data.program_ids if len(v)>1)
        b[spot[1]:spot[1]+4]=b[spot[0]:spot[0]+4]
        changes['permutation']=b
        for kind,invalid in changes.items():
            bad=folder/('bad-'+kind)
            bad.write_bytes(invalid)
            run_host(['execute',PROGRAM,bad,folder/(kind+'.out'),data.parent],folder/(kind+'.log'),threads,okay=False)
        (folder/'execution.json').write_text(json.dumps(meta,indent=2)+'\n')
        print(json.dumps(meta),flush=True)
        return
    receipt=folder/'receipt'
    if action=='prove':
        require((folder/'executed').read_bytes()==data.expected,'check original execution before sealing')
        require(not receipt.exists(),'a native proof already exists; use verify')
        meta=run_host(['prove',*before,folder/'pending.receipt','succinct',data.parent],folder/'prove.log',threads)
        (folder/'pending.receipt').replace(receipt)
        (folder/'proof.json').write_text(json.dumps(meta,indent=2)+'\n')
    checked=verified_journal(HOST,ID.read_text().strip(),receipt)
    require(checked==data.expected,'different statement after fresh native verification')
    views,external=read_journal(checked,data.trust,data.signed,data.notes)
    stock=run_host(['verify',ID.read_text().strip(),receipt,folder/'stock.verified'],folder/'standalone-verify.log',threads)
    require((folder/'stock.verified').read_bytes()==data.expected,'stock independent verification output differs')
    wrong=bytearray.fromhex(ID.read_text().strip());wrong[0]^=1
    run_host(['verify',bytes(wrong).hex(),receipt,folder/'wrong-image'],folder/'wrong-image.log',threads,okay=False)
    run_host(['verify',ID.read_text().strip(),data.parent,folder/'wrong-parent'],folder/'wrong-parent.log',threads,okay=False)
    results=[]
    first_per_source=[]
    for epoch,(stage,peaks) in enumerate(zip(data.stages,data.heads,strict=True),1):
        n=stage['size'];pin=data.tree.at(n).root
        frequency=Counter(k for row in data.labels[:n] for k in set(row))
        for key in [max(frequency,key=frequency.get),min(frequency,key=frequency.get),b'!absent-ordered-source!']:
            for lo,hi,latest in [(0,n,False),(n//2,n,True),(n,n,False)]:
                query=[epoch,n,pin,key,lo,hi,latest]
                positions=[p for p in range(lo,hi) if key in data.labels[p]]
                if latest:
                    positions=positions[-1:]
                wire=[b'OCcold01',receipt.read_bytes(),data.signed,
                      query_packet(peaks,key,lo,hi,latest=latest),[data.raw[p] for p in positions]]
                value=receive(case,query,wire)
                require(value==[external,[[p,data.raw[p]] for p in positions]],'cold original source semantics differ')
                if len(first_per_source)<epoch:
                    response=encode(wire)
                    compressed=compressed_sizes(response)
                    tic=perf_counter()
                    require(receive(case,query,decode(response))==value,'fresh verification changed')
                    first_per_source.append(dict(epoch=epoch,cut=n,returned=len(positions),catalogue_proof=len(wire[3]),
                                                 cold_compression=compressed,cold_wall_seconds=perf_counter()-tic))
                if not results:
                    public_file=folder/'example.request'
                    public_file.write_bytes(encode(query))
                    payload=encode(wire)
                    (folder/'example.packet').write_bytes(payload)
                    child=subprocess.run([sys.executable,Path(__file__).resolve(),'--receive',case,public_file],
                                         input=payload,capture_output=True,check=True)
                    require(decode(child.stdout)==value,'isolated stock cold receiver disagreed')
                    altered=list(query);altered[2]=bytes([pin[0]^1])+pin[1:]
                    for false_query,false_wire in [(altered,wire),(query,[*wire[:-1],[wire[-1][0]+b'!',*wire[-1][1:]]])]:
                        try:
                            receive(case,false_query,false_wire)
                        except (ValueError,AssertionError):
                            pass
                        else:
                            raise ValueError('different original pin or raw answer passed')
                    example_sizes=compressed_sizes(payload)
                results.append(dict(epoch=epoch,name=key.hex(),lo=lo,hi=hi,latest=latest,
                                    rows=len(positions),proof_bytes=len(wire[3]),cbor=len(encode(wire))))
    for i,measurement in enumerate(first_per_source):
        n=measurement['cut']
        link=raw_head.prove(data.trust.origin,data.signed,data.evidence_tree,n,data.notes)
        baseline,_=genesis.pack(link,data.raw[:n],None)
        br=min((b'GRB'+bytes([layout])+brotli_bytes(encode([link,genesis.record_tape(data.raw[:n],layout),None]),compress=True)
                for layout in range(3)),key=len)
        canonical=genesis.TAG+br[3:4]+brotli_bytes(br[4:],compress=False)
        require(genesis.unpack(canonical,n)==genesis.unpack(baseline,n),'different raw replay transport')
        stamp=perf_counter()
        require(full_replay(case,baseline,views[:i+1])==external,'raw replay used a different external source')
        replay_elapsed=perf_counter()-stamp
        measurement.update(raw_replay_bytes=min(len(baseline),len(br)),raw_replay_wall_seconds=replay_elapsed)
    result=dict(external_signed_size=external,rounds=data.stages,approved_catalog_image=ID.read_text().strip(),
                approved_original_image=data.trust.raw_image.hex(),receipt_bytes=receipt.stat().st_size,
                receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),prior_receipt_bytes=data.parent.stat().st_size,
                prior_receipt_sha256=sha256(data.parent.read_bytes()).hexdigest(),queries=results,
                original_raw_replay_packet_bytes=len(baseline),raw_records=len(data.raw),
                original_raw_body_bytes=sum(map(len,data.raw)),full_raw_replay_best_bytes=min(len(baseline),len(br)),
                full_raw_replay_seconds=replay_elapsed,example_transports=example_sizes,stock_verify_seconds=stock['wall_seconds'],
                matched_issuances=first_per_source,
                source_price=catalogue_work(data),
                public_negatives=['wrong_program','prior_receipt_as_new_proof','wrong_raw_pin','altered_raw_result'])
    (folder/'verified.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('rounds','queries')}),flush=True)


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--receive':
        sys.stdout.buffer.write(encode(receive(sys.argv[2],decode(Path(sys.argv[3]).read_bytes()),decode(sys.stdin.buffer.read()))))
    else:
        cli=argparse.ArgumentParser(description=__doc__)
        cli.add_argument('action',choices=('prepare','execute','prove','verify'))
        cli.add_argument('--case',choices=('go','sabre'),default='sabre')
        cli.add_argument('--threads',type=int,default=8)
        cli.add_argument('--end',type=int)
        args=cli.parse_args()
        run(args.case,args.action,args.threads,args.end)
