"""Match the paged whole-row proof and reusable ordinary residual to the identical signed gap cohorts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from build_raw_row_projection import ROOT, PAGE_ID, ID, HOST
from check_raw_row_projection import material, sets
from check_scaled_partial_raw import origin, stock, public_queries
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARD_ROOT
import partial_raw_gap_service as gaps
import raw_row_projection as rows
import row_projection_transport as columns
from raw_row_pages import Pages
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,read_questions
import shared_window_codec as codec


ENTRY=Path(__file__).resolve()


def source_data(n,budget):
    if n==464:
        d,_,s,schedule=material('sabre',n,budget)
        samples={}
        for name,role,dates,qs in sets(s):
            signal=signed.prove(s.trust.origin,s.signature,s.tree,dates[-1],s.notes)
            samples[name]=(role,dates,qs,wanted(s,qs),signal)
        old=GUARD_ROOT/('sabre'+str(n))/('b'+str(budget))
        return d,s.raw,schedule,[v.size for v in s.views['ordinary'][1:]],samples,old,s
    s,raw,tree,signal=origin(n)
    d=ROOT/('sabre'+str(n));d.mkdir(parents=True,exist_ok=True)
    old=GUARD_ROOT/('sabre'+str(n))/('p'+str(budget))
    dates=caps.decode((old/'ordinary-sparse/dates').read_bytes());schedule=caps.decode((old/'schedule').read_bytes())
    accepted=public_queries(s,raw,stock(s,raw),tree,dates)
    return d,raw,schedule,dates,{f'{role}-{cohort}':(role,dates,q,expected,signal)
              for (role,cohort),(q,expected) in accepted.items()},old,s


def drive(n,budget,mode):
    d,raw,schedule,dates,tests,old,source=source_data(n,budget)
    entries,_,_,table,work=rows.prepare(raw,schedule);pages=Pages(raw,entries,dates)
    if mode=='make':
        (d/'pages.job').write_bytes(pages.job);(d/'pages.journal').write_bytes(pages.journal)
        (d/'pages.prepared.json').write_text(json.dumps(dict(work,page_counts=pages.counts,
              page_sha_blocks=pages.public_sha_blocks,merkle_sha_blocks=2*max(0,pages.tree.count-1)),indent=2)+'\n')
        print(n,pages.counts,flush=True);return
    sealed=mode=='pack';page_receipt=(d/'pages.receipt').read_bytes() if sealed else b''
    if sealed:require((d/'pages.verified').read_bytes()==pages.journal,'ordinary page proof has not been verified')
    dense_home=ROOT/'sabre464'
    dense_journal=(dense_home/'dense.verified').read_bytes();dense_receipt=(dense_home/'dense.receipt').read_bytes()
    results={};prices={}
    for name,(role,selected,q,expected,signal) in tests.items():
        end=selected[-1];positions={p for ans in expected for p,_ in ans}
        case=d/'paged'/name;case.mkdir(exist_ok=True,parents=True)
        ref=old/name
        descriptors={'req':codec.encode(pack_questions(q))[0],'dates':caps.encode(selected),
                     'expected':caps.encode([sha256(caps.encode(ans)).digest() for ans in expected])}
        for key,value in descriptors.items():
            if (ref/key).exists():require((ref/key).read_bytes()==value,'different genuine comparison '+key)
            (case/key).write_bytes(value)
        literal=ref/'raw-control'
        if not literal.exists() and n==464:literal=d/f'ordinary-{end}-sparse'/'literal'
        tag,official,calendar,layout,tape=transport(literal.read_bytes())
        import shared_window_genesis as genesis
        require(tag==b'RGfull01' and official==signal and calendar==selected and genesis.records(tape,layout,end)==list(raw[:end]),
                'unmatched public signature, raw rows or cohort')
        obj=rows.build_delivery(entries,raw,table,end,positions,selected,q,signal,page_receipt,reuse_outputs=0)
        obj[0]=b'RRpgLog1';obj[4]=pages.prefix(end);arms={'pages':obj}
        residual=[i for i in range(end) if i not in positions and any(entries[i][1])]
        if len(residual)==1:
            t=rows.Directory(rows.TreeHash,True);t.append_leaf(rows.fact(*entries[residual[0]]))
            if dense_journal==b'RRvalid1'+(1).to_bytes(4,'big')+t.root():
                arms['shared-single']=rows.build_delivery(entries,raw,t,end,positions,selected,q,signal,
                                                          dense_receipt,reuse_outputs=2)
        scores={}
        gap_root=GUARD_ROOT/('sabre'+str(n))/('p'+str(budget))
        shared_gap=gap_root/name/'warm'
        if shared_gap.exists():
            twin=transport(shared_gap.read_bytes())
            require(twin[0]==b'RGpage01' and twin[1]==signal and twin[-1]==selected and
                    (gap_root/name/'req').read_bytes()==descriptors['req'] and
                    (gap_root/name/'expected').read_bytes()==descriptors['expected'],'different paged gap contract')
            if sealed and (gap_root/'native.verified').exists():twin[3]=(gap_root/'native.receipt').read_bytes()
            if not sealed or twin[3]:arms['matched-gap']=twin
        for arm,obj in arms.items():
            warm=list(obj);warm[3]=b'';visible,mechanism=columns.best(warm,q,memo=prices)
            (case/(arm+'-warm')).write_bytes(visible);m=dict(warm=len(visible),warm_codec=mechanism)
            if sealed:
                data,mechanism=columns.best(obj,q,memo=prices);(case/(arm+'-cold')).write_bytes(data)
                m.update(cold=len(data),cold_codec=mechanism,receipt_bytes=len(obj[3]))
            scores[arm]=m
        results[name]=dict(requests=len(q),positions=len(positions),unreturned_partials=len(residual),
                   literal=literal.stat().st_size,arms=scores)
    (d/('pages.prices.json' if sealed else 'pages.warm.json')).write_text(json.dumps(dict(
        records=n,operator_signed_size=signal[0][0],original_sealed_auxiliary=[v.size for v in source.views['ordinary'][1:]],
        additional_replayed_auxiliary=[v for v in dates if v not in [x.size for x in source.views['ordinary']]],
        cases=results),indent=2)+'\n')
    print(n,{k:v['arms'] for k,v in results.items() if k in ('ordinary-sparse','ordinary-popular') or '464' in k},flush=True)


def child(case,arm,variant,folder):
    _,trust,_,_,_,go=config('sabre');guard=GUARD_ROOT/'sabre/guard-sparse/check'
    profile=json.loads((guard.parent/'profile.json').read_bytes())
    require(profile['policy']==trust.policy.hex() and sha256(guard.read_bytes()).hexdigest()==profile['sha256'],'unexpected guard')
    q=read_questions(codec.decode((folder/'req').read_bytes()));dates=caps.decode((folder/'dates').read_bytes())
    packet=columns.restore(transport((folder/(arm+'-'+variant)).read_bytes()),q,expected_dates=dates)
    approved=PAGE_ID if arm=='pages' else ID if arm=='shared-single' else GUARD_ROOT/'raw-gap-pages.id'
    require(packet[0]=={'pages':b'RRpgLog1','shared-single':b'RRlog001','matched-gap':b'RGpage01'}[arm],
            'unexpected program for this source claim')
    journal=Path('installed.journal').read_bytes() if variant=='warm' else None
    if arm=='matched-gap':
        ans,work=gaps.read(trust,case.split('-')[0],dates,q,packet,approved.read_text().strip(),Path('stock-verifier').resolve(),
                           guard,go,installed_journal=journal,sparse=True)
    else:
        ans,work=rows.read(trust,case.split('-')[0],dates,q,packet,approved.read_text().strip(),Path('stock-verifier').resolve(),guard,go,
                           installed=journal,sparse=True)
    return caps.encode([sha256(caps.encode(a)).digest() for a in ans]),work


def verify(n,budget):
    d=ROOT/('sabre'+str(n));scores=json.loads((d/'pages.prices.json').read_bytes())['cases']
    store,_,_,_,_,go=config('sabre');guard=GUARD_ROOT/'sabre/guard-sparse/check';results={}
    for case,cur in scores.items():
        results[case]={};folder=(d/'paged'/case).resolve()
        for arm in cur['arms']:
            for mode in ('cold','warm'):
                idfile=PAGE_ID if arm=='pages' else ID if arm=='shared-single' else GUARD_ROOT/'raw-gap-pages.id'
                journal=(d/'pages.verified' if arm=='pages' else ROOT/'sabre464/dense.verified' if arm=='shared-single'
                         else GUARD_ROOT/('sabre'+str(n))/('p'+str(budget))/'native.verified')
                with TemporaryDirectory() as name:
                    cut=Path(name)
                    assets=[store/'trust',guard,guard.parent/'profile.json',go,idfile]
                    if arm=='matched-gap':assets.append(GUARD_ROOT/'raw-sha.so')
                    for src in assets:
                        link=cut/src;link.parent.mkdir(exist_ok=True,parents=True);link.symlink_to(src.resolve())
                    (cut/'stock-verifier').symlink_to(HOST.resolve())
                    if mode=='warm':(cut/'installed.journal').symlink_to(journal.resolve())
                    cmd=[sys.executable,ENTRY,'child',str(n),str(budget),'--case',case,'--arm',arm,'--variant',mode,'--area',folder]
                    start=perf_counter();p=subprocess.run(cmd,cwd=cut,capture_output=True)
                    if p.returncode:raise RuntimeError(p.stderr.decode())
                    require(p.stdout==(folder/'expected').read_bytes(),'different physically returned original answer')
                    results[case][arm+'-'+mode]=dict(seconds=perf_counter()-start,**json.loads(p.stderr))
    (d/'pages.checked.json').write_text(json.dumps(results,indent=2)+'\n');print(n,len(results),flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=('make','warm','pack','verify','child'))
    a.add_argument('n',type=int);a.add_argument('budget',type=int);a.add_argument('--case');a.add_argument('--arm')
    a.add_argument('--variant');a.add_argument('--area',type=Path);v=a.parse_args()
    if v.action=='child':
        data,stats=child(v.case,v.arm,v.variant,v.area);sys.stdout.buffer.write(data);print(json.dumps(stats),file=sys.stderr)
    elif v.action=='verify':verify(v.n,v.budget)
    else:drive(v.n,v.budget,v.action)
