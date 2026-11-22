"""Cold byte and answer comparisons for the same actual source statements with transparent and final-pairing receipts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import zstandard

from check_conditioned_issuer_carriage import inputs as prior_choices
from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
from check_source_cut_transport import BLOCKS,TAG,transform
from conditioned_issuer_carriage import convert
import external_prefix_caps as caps
import licensed_projection_receiver as transport
from packed_digit_runs import require
import paired_source_backends as stage
import shared_window_codec as codec
from shared_window_service import read_questions
import validity_cold_receiver as caps_reader


DATA=Path('tmp/licensed-record-projection-2026-11-22')
GOLD=Path('tmp/shared-successor-facts-2026-11-22')
FAMILIES=('carry','ordinary','directory','full-native','successor','compact31')


def detached(case,backend,family,qfile,packet,dates,*,cpu=None):
    store,_,_,wasm,mapper,notes=config(case)
    public={store/'trust',notes}
    if family=='genesis':public.update([wasm,mapper])
    else:
        public.add(stage.BACKENDS)
        if family in ('carry','ordinary'):public.update([wasm,mapper])
        if family!='carry':public.add(store.parent/'final-binary_issuances.id')
        if family in ('successor','compact31'):public.add(caps_reader.BH)
        if family=='successor':public.add(stage.SUCCESSOR/'approved/successor_source.id')
        elif family=='compact31':public.update([caps_reader.BASE,caps_reader.IMAGES['compact31']])
    with TemporaryDirectory() as temp:
        for source in public:
            name=Path(temp)/source;name.parent.mkdir(parents=True,exist_ok=True);name.symlink_to(source.resolve())
        cmd=[sys.executable,Path(__file__).with_name('paired_source_receiver.py').resolve(),case,backend,family,qfile.resolve(),packet.resolve()]
        if family=='genesis':cmd+=['--calendar',*map(str,dates)]
        if cpu is not None:cmd=['taskset','-c',str(cpu),*cmd]
        return subprocess.run(cmd,cwd=temp,capture_output=True)


def candidates(case,n,name,q,family,signal):
    path=DATA/(case+str(n))/'ordinary'/name
    if family in ('carry','ordinary'):
        choices=[*path.glob('project-*-ordinary-fresh.sw'),*path.glob('project-ordinary-fresh-layout*.sw'),
                 *path.glob('project-carry-fresh-layout*.sw'),*path.glob('separate-*-fresh.sw')]
        for f in sorted(choices):
            obj=transport.decode(f.read_bytes());obj[1]=family;obj[2]=b''
            yield f.stem,obj
    elif family in ('directory','full-native'):
        pattern='original-dir*' if family=='directory' else 'native-full-*'
        for f in sorted(path.glob(pattern+'fresh.sw')):
            obj=transport.decode(f.read_bytes())
            if obj[0] in (b'LPknownD',b'LPnative',b'LPfull01',b'LPknownH'):
                obj[2]=b'';yield f.stem,obj
    else:
        for role,old in prior_choices(case,n,name):
            if role!=family:continue
            msg=transport.decode(old.read_bytes())
            if role=='compact31' and msg[0]!=b'AVcold01':continue
            require(msg[1]==stage.files(case,family)[1].read_bytes(),'different original source receipt in earlier comparison')
            new=convert(msg,q,signal,encode=True);new[1]=b''
            yield old.stem,new


def representative(case,backend,envelopes,family,request,dest,gold,dates):
    rank=min(envelopes,key=lambda item:item[0])
    paths={}
    for transport_name,(size,choice,blob) in rank[3].items():
        path=dest/(family+'-'+transport_name+'.wire');path.write_bytes(blob)
        outcome=detached(case,backend,family,request,path,dates)
        assert outcome.returncode==0,(case,backend,family,choice,outcome.stderr[-1000:])
        assert outcome.stdout==gold,(family,'different authenticated original response')
        paths[transport_name]=dict(bytes=size,receipt_framing=choice,sha256=sha256(blob).hexdigest())
    return dict(best=rank[0],source_choice=rank[1],full_transports=paths,
                comparisons={label:n for n,label,_,_ in envelopes},answer_vector_sha256=sha256(gold).hexdigest())


def run(case,backend,families):
    n,_=stage.CASES[case];base=DATA/(case+str(n))/'ordinary';sroot=GOLD/(case+str(n));dest=stage.ROOT/(case+str(n))/backend
    dest.mkdir(parents=True,exist_ok=True)
    saved=dest/'checked.json';reports=json.loads(saved.read_bytes()) if saved.exists() else {}
    for cohort in ('sparse','all'):
        source=base/cohort;where=dest/cohort;where.mkdir(exist_ok=True)
        req=source/'request';q=read_questions(codec.decode(req.read_bytes()));expected=(sroot/'mixed-ordinary'/(cohort+'-answers')).read_bytes()
        reference=json.loads((base/'checked.json').read_bytes())[cohort];dates=reference['held_issuer_sizes']
        signal=transport.decode((source/'original-dir-side-fresh.sw').read_bytes())[3]
        details=reports.setdefault(cohort,dict(questions=len(q),request_sha256=sha256(req.read_bytes()).hexdigest(),
                              request_bytes=req.stat().st_size,raw_distinct_held=len({r[1] for r in q}),native_held=len({r[0] for r in q}),arms={}))
        for family in families:
            if family=='genesis':
                entries={}
                for label in ('sw','br11'):
                    path=sroot/'full-original-controls'/('original-genesis.'+label)
                    result=detached(case,'raw',family,req,path,dates)
                    assert result.returncode==0,(family,result.stderr[-900:]);assert result.stdout==expected
                    entries[label]=dict(bytes=path.stat().st_size,sha256=sha256(path.read_bytes()).hexdigest())
                details['arms'][family]=dict(best=min(v['bytes'] for v in entries.values()),transports=entries,
                                 calendar=dates,receipt_bytes=0,answer_vector_sha256=sha256(expected).hexdigest())
            else:
                parent='ordinary' if family in ('directory','full-native') else family
                image,stark,groth=stage.files(case,parent);file=stark if backend=='stark' else groth
                receipt=file.read_bytes();slot=1 if family in ('successor','compact31') else 2
                variants=[('stock',receipt)]
                if backend=='stark':variants.extend(('shuffle-'+str(v),TAG+bytes([j])+transform(receipt,j)) for j,v in enumerate(BLOCKS))
                seen=set();options=[]
                for name,obj in candidates(case,n,cohort,q,family,signal):
                    fingerprint=sha256(caps.encode(obj)).digest()
                    if fingerprint in seen:continue
                    seen.add(fingerprint)
                    best_by={}
                    for note,rec in variants:
                        obj[slot]=rec;sw=codec.encode(obj)[0];raw=caps.encode(obj)
                        # These are the existing service modes plus Zstd-19. Use the same 4-byte Brotli prefix as seal-free raw genesis.
                        bytype={'sw':sw,'zstd19':b'CU1'+zstandard.ZstdCompressor(level=19).compress(raw),'br11':b'QXbr'+brotli_bytes(raw,compress=True)}
                        for fmt,blob in bytype.items():
                            if fmt not in best_by or len(blob)<best_by[fmt][0]:best_by[fmt]=len(blob),note,blob
                    options.append((min(v[0] for v in best_by.values()),name,0,best_by))
                assert options,(case,cohort,family)
                report=representative(case,backend,options,family,req,where,expected,dates)
                report.update(source_receipt=len(receipt),source_receipt_sha256=sha256(receipt).hexdigest(),source_program=image)
                details['arms'][family]=report
            saved.write_text(json.dumps(reports,indent=2)+'\n')
            print(case,backend,cohort,family,details['arms'][family]['best'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=stage.CASES);p.add_argument('backend',choices=('stark','groth16'))
    p.add_argument('families',nargs='*')
    v=p.parse_args();families=v.families or ['genesis',*FAMILIES]
    require(set(families)<=set((*FAMILIES,'genesis')),'unknown source role');run(v.case,v.backend,families)
