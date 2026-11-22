"""Compare complete cold, native-pinned source-index, original-directory, carry and raw responses."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from tempfile import NamedTemporaryFile,TemporaryDirectory
from pathlib import Path
import subprocess
import sys
from time import perf_counter

import alphabetic_range_service as temporal
import alphabetic_source as alphabetic
import check_extended_source_queries as controls
from check_extension_crossover import brotli_bytes
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from native_crossover_reader import RANGE,SORTED,carriage,public_config
from original_extension_indexes import build_case
from packed_digit_runs import require
import rank_source_windows as carry
from rfc_source_batch import aligned_widths
import shared_manifest_source as frames
import shared_window_codec as codec
import shared_window_genesis as replay
import shared_window_genesis_head as signed
import shared_window_service as windows
from snapshot_hash_archive import Archive
import snapshot_window_service as sorted_service


SOURCE=Path('tmp/large-original-source-2026-11-22')
AREA=Path('tmp/native-source-crossover-2026-11-22')
SORTED_HOME=Path('tmp/flat-sorted-source-2026-11-22')
RANGE_HOME=Path('tmp/range-source-2026-11-22')
PREFIX_HOME=Path('tmp/alphabetic-source-2026-11-22/nested')
READER=Path(__file__).with_name('native_crossover_reader.py')


def put(path,data):
    """Allow independent new-source arms to use the same immutable request or golden answer."""
    if path.is_file() and path.read_bytes()==data:
        return
    with NamedTemporaryFile(dir=path.parent,delete=False) as writer:
        writer.write(data)
        temporary=writer.name
    os.replace(temporary,path)


def run_receiver(case,kind,qwire,response):
    installed=public_config(case,kind)
    public_files=[
        Path('tmp/horizon-projection-2026-11-21')/(case+'128')/'trust',
        Path('tmp/horizon-projection-2026-11-21')/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id'),
        RANGE_HOME/'resume/alphabetic_ranges.id',RANGE_HOME/'alphabetic_source.id',
        PREFIX_HOME/'alphabetic_source.id',SORTED_HOME/'approved/flat_sorted_source.id',
        installed.host,installed.reader,installed.wasm,installed.notes]
    with TemporaryDirectory() as empty:
        for src in public_files:
            local=Path(empty)/src
            local.parent.mkdir(parents=True,exist_ok=True)
            local.symlink_to(src.resolve())
        return subprocess.run([sys.executable,READER.resolve(),case,kind,qwire.resolve(),response.resolve()],
                              cwd=empty,capture_output=True)


def checked_reader(case,kind,qwire,response,truth):
    start=perf_counter()
    call=run_receiver(case,kind,qwire,response)
    require(call.returncode==0,call.stderr.decode()[-2000:])
    # Compare every raw byte and occurrence in canonical order, not merely quantities or warm digests.
    assert call.stdout==truth
    return dict(bytes=response.stat().st_size,sha256=sha256(response.read_bytes()).hexdigest(),
                answer_sha256=sha256(call.stdout).hexdigest(),fresh_process_seconds=perf_counter()-start)


def ensure_rejection(case,kind,qfile,path):
    result=run_receiver(case,kind,qfile,path)
    require(result.returncode!=0 and not result.stdout,'invalid altered historical input accepted by detached reader')


def save_plan(area,case,kind,qfile,truth,label,value):
    z,b,alternatives=carriage(value)
    scores={}
    for enc,wire in [('sw',z),('br11',b)]:
        path=area/(label+'.'+enc)
        put(path,wire)
        scores[enc]=checked_reader(case,kind,qfile,path,truth)
    best=min(scores,key=lambda key:scores[key]['bytes'])
    return dict(response_bytes=scores[best]['bytes'],best=best,sha256=scores[best]['sha256'],
                cold_receipt_bytes=len(value[1]),full_sw_options=alternatives,formats=scores)


def original_frames(s,qs,certificate):
    body,_=carry.build(s,qs)
    return [b'RCorig01',certificate.read_bytes(),s.signature,body]


def materials(s,case,count,arms):
    files={}
    installed=public_config(case,'ordinary')
    pairs=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k]))
           for k in ('ordinary','grouped')]
    if 'flat' in arms:
        a=Archive()
        m=flat.Material(s,a)
        cert=SORTED_HOME/(case+str(count))/'receipt'
        received=verified_journal(s.host,installed.flat,cert)
        assert received==m.job(pairs)[1]
        files['flat']=(cert.read_bytes(),m,a)
    if 'range' in arms:
        old_index=len(s.views['ordinary'])-2
        old=alphabetic.Publisher(s,stop=old_index)
        new=alphabetic.Publisher(s,first=old_index)
        a=temporal.Publisher([old,new])
        previous=(PREFIX_HOME/case/'receipt' if old.size==128 else RANGE_HOME/case/str(old.size)/'snapshot/receipt')
        snap=verified_journal(s.host,installed.prefix,previous)
        peaks=[]
        at=0
        for width in aligned_widths(0,old.size):
            peaks.append(s.tree.at(old.size).subroot(at,width))
            at+=width
        _,expected=a.job(bytes.fromhex(installed.interval),pairs,headers=frames.source_headers(s)[old_index:],
                         prefix=(bytes.fromhex(installed.prefix),snap,peaks))
        cert=RANGE_HOME/case/str(count)/'resume-native/receipt'
        received=verified_journal(s.host,installed.fused,cert)
        assert received==expected and received.startswith(b'ARcover3')
        files['range']=(cert.read_bytes(),a)
    return files


def packets(s,kind,qs,prepared,arms):
    if 'original' in arms:
        yield 'original_directory',controls.native(s,kind,qs)
        yield 'original_carry',original_frames(s,qs,prepared['carry'])
    old=alphabetic.compact_claim(kind,s.sources[kind],qs)
    if 'range' in prepared:
        cert,archive=prepared['range']
        for w in (False,True):
            body,_=temporal.build(s,archive,kind,qs,weighted=w)
            yield 'resume-native-'+('weighted' if w else 'regular'),[RANGE,cert,s.signature,[old,body]]
    if 'flat' in prepared:
        cert,tree,pages=prepared['flat']
        for mode in ('window','raw','latest'):
            for c in (True,False):
                body,_=sorted_service.build(s,tree,pages,kind,qs,mode=mode,compact_proof=c)
                yield 'flat-'+mode+('-compact' if c else '-plain'),[SORTED,cert,s.signature,[old,body]]


def make_direct(s,out):
    link=signed.prove(s.trust.origin,s.signature,s.tree,len(s.raw),s.notes)
    standard,_=replay.pack(link,s.raw,None)
    bs=[b'GRB'+bytes([t])+brotli_bytes(caps.encode([link,replay.record_tape(s.raw,t),None]),compress=True) for t in range(3)]
    paths={}
    for label,wire in [('sw',standard),('br11',min(bs,key=len))]:
        path=out/('original-genesis.'+label)
        put(path,wire)
        paths[label]=path
    return paths


def run(case,count,arms,out,dataset,*,negatives=True):
    area=out/case/str(count)
    area.mkdir(parents=True,exist_ok=True)
    s=build_case(case,count,folder=dataset)
    baseline=json.loads((dataset/case/str(count)/'matched-original-queries.json').read_bytes())
    calendars=[v.size for v in s.views['ordinary'][1:]]
    assert baseline['calendar']==calendars and baseline['external_signed_size']==s.sources['ordinary'][2]
    material=materials(s,case,count,arms)
    if 'original' in arms:
        material['carry']=dataset/case/str(count)/'published'/str(len(calendars))/'source.receipt'
    raw_paths=make_direct(s,area) if 'original' in arms else None
    if raw_paths:
        assert raw_paths['sw'].stat().st_size==baseline['direct']['standard']
        assert raw_paths['br11'].stat().st_size==baseline['direct']['brotli11']
    result={}
    for role in ('ordinary','grouped'):
        result[role]={}
        for many in (False,True):
            mode='complete_popular' if many else 'rare_latest_and_absence'
            where=area/role/mode
            where.mkdir(parents=True,exist_ok=True)
            prev_baseline=baseline['profiles'][role][mode]
            q=controls.questions(s,role,many)
            qwire=codec.encode(windows.pack_questions(q))[0]
            qfile=where/'request'
            put(qfile,qwire)
            assert windows.read_questions(codec.decode(qfile.read_bytes()))==q
            wanted=controls.wanted(s,q)
            truth=caps.encode(wanted)
            distinct={p:v for response in wanted for p,v in response}
            put(where/'records.cbor',truth)
            seen={}
            prices={}
            rejected={}
            if raw_paths:
                for enc,p in raw_paths.items():
                    prices.setdefault('original_genesis',{})[enc]=checked_reader(case,role,qfile,p,truth)
            for label,value in packets(s,role,q,material,arms):
                h=sha256(caps.encode(value)).hexdigest()
                if h in seen:
                    first=seen[h]
                    for enc in ('sw','br11'):
                        origin=where/(first+'.'+enc)
                        alternate=where/(label+'.'+enc)
                        # Every invocation retains a standalone named input for each layout choice.
                        put(alternate,origin.read_bytes())
                    prices[label]=dict(same_as=first,response_bytes=prices[first]['response_bytes'],
                                       sha256=prices[first]['sha256'])
                    continue
                seen[h]=label
                price=save_plan(where,case,role,qfile,truth,label,value)
                prices[label]=price
                prev=baseline['profiles'][role][mode]
                assert prev['request_bytes']==len(qwire) and prev['requests']==len(q)
                if label in ('original_carry','original_directory'):
                    previous=prev['proofs'][label]
                    assert (price['response_bytes'],price['sha256'])==(previous['response_bytes'],previous['sha256'])
                if negatives and not many and value[0] in (RANGE,SORTED) and value[0].decode() not in rejected:
                    altered=[list(row) for row in q]
                    idx=next(i for i,r in enumerate(altered) if r[0]==1)
                    corrupted=bytes([altered[idx][-1][0]^1])+altered[idx][-1][1:]
                    for r in altered:
                        if r[0]==1: r[-1]=corrupted
                    badq=where/('altered-issuer-'+value[0].decode())
                    put(badq,codec.encode(windows.pack_questions(altered))[0])
                    ensure_rejection(case,role,badq,where/(label+'.sw'))
                    invalid=deepcopy(value)
                    if case=='sabre':
                        invalid[2][0]['tree_head_signature']='AAAA'
                    else:
                        invalid[2][0]=b'bad signed note'
                    bad=where/('altered-signer-'+value[0].decode())
                    put(bad,carriage(invalid)[0])
                    ensure_rejection(case,role,qfile,bad)
                    rejected[value[0].decode()]=['changed all copies of interior issuer mapping','changed original log signature']
            measured={k:v['response_bytes'] for k,v in prices.items() if 'response_bytes' in v}
            for k,v in prev_baseline['proofs'].items():
                if k in measured:
                    assert measured[k]==v['response_bytes']
                else:
                    measured[k]=v['response_bytes']
            measured['original_genesis']=min(baseline['direct']['standard'],baseline['direct']['brotli11'])
            best=min(measured,key=measured.get)
            derived={k:n for k,n in measured.items() if k.startswith(('resume-native-','flat-'))}
            incumbent=min(measured[k] for k in ('original_genesis','original_directory','original_carry'))
            comparison=dict(best=best,best_bytes=measured[best],best_original_bytes=incumbent)
            if derived:
                won=min(derived,key=derived.get)
                comparison.update(best_extra=won,best_extra_bytes=derived[won],
                                  extra_minus_best_original=derived[won]-incumbent)
            result[role][mode]=dict(comparison=comparison,request_bytes=len(qwire),request_sha256=sha256(qwire).hexdigest(),queries=len(q),
                held_original_epochs=sorted({r[0] for r in q}),expected_original_record_bytes=len(truth),
                returned_occurrences=sum(len(row) for row in wanted),distinct_returned_positions=len(distinct),
                distinct_raw_body_bytes=sum(len(body) for body in distinct.values()),
                expected_sha256=sha256(truth).hexdigest(),matched=prices,asserted_rejections=rejected)
            print(case,count,role,mode,{k:v.get('response_bytes',v.get('br11',{}).get('bytes')) for k,v in prices.items()},flush=True)
    installed=public_config(case,'ordinary')
    certs={k:dict(bytes=len(material[k][0]),sha256=sha256(material[k][0]).hexdigest())
           for k in ('range','flat') if k in material}
    report=dict(case=case,end=count,calendar=calendars,signed=s.sources['ordinary'][2],
                raw_prefix=s.tree.at(count).root.hex(),
                approved=dict(policy=s.trust.policy.hex(),raw_image=s.trust.raw_image.hex(),original=s.images,
                              range_source=installed.interval,resumed=installed.fused,previous=installed.prefix,
                              sorted_source=installed.flat),certificates=certs,
                selected_arms=sorted(arms),native_original_pins='Every original request carries every specified BI or BG2 release pin.',
                policies='Installed public verifier programs and policy. No per-log historical resolver state in the reader.',
                response_transport='Entire message SWbytes1 raw/shared/zstd3 or QXbr Brotli-11, matching check_extended_source_queries.',
                profiles=result)
    (area/('results-'+'-'.join(sorted(arms))+'.json')).write_text(json.dumps(report,indent=2)+'\n')
    return report


def isolated_saved(case,count,out,arms):
    area=out/case/str(count)
    info=json.loads((area/('results-'+'-'.join(sorted(arms))+'.json')).read_bytes())
    verified={}
    checks=0
    for kind,profiles in info['profiles'].items():
        for cohort,v in profiles.items():
            where=area/kind/cohort
            q,truth=where/'request',(where/'records.cbor').read_bytes()
            assert sha256(q.read_bytes()).hexdigest()==v['request_sha256'] and sha256(truth).hexdigest()==v['expected_sha256']
            distinct={}
            for name,row in v['matched'].items():
                if 'same_as' in row:
                    continue
                template=area/'original-genesis' if name=='original_genesis' else where/name
                for enc in ('sw','br11'):
                    path=template.with_suffix('.'+enc)
                    stated=row[enc] if name=='original_genesis' else row['formats'][enc]
                    actual=sha256(path.read_bytes()).hexdigest()
                    assert actual==stated['sha256']
                    if actual not in distinct:
                        result=checked_reader(case,kind,q,path,truth)
                        assert result['sha256']==actual
                        distinct[actual]=dict(name=path.name,bytes=result['bytes'],answer=result['answer_sha256'])
                        checks+=1
            verified[kind+'/'+cohort]=distinct
    result=dict(unique_request_message_checks=checks,
                local_state='Each reader starts in an empty working directory with only installed code, verifier IDs, public log policy, and the supplied request/response.',
                responses=verified)
    (area/'isolated-read.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['sabre','go'])
    p.add_argument('end',type=int)
    p.add_argument('--arms',nargs='+',choices=['original','range','flat'],default=['original','range','flat'])
    p.add_argument('--out',type=Path,default=AREA)
    p.add_argument('--dataset',type=Path,default=SOURCE)
    p.add_argument('--verify-saved',action='store_true')
    opt=p.parse_args()
    if opt.verify_saved:
        print(isolated_saved(opt.case,opt.end,opt.out,set(opt.arms))['unique_request_message_checks'])
    else:
        run(opt.case,opt.end,set(opt.arms),opt.out,opt.dataset)
