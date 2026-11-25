"""Verify the complete old fused receipt and re-enter a certified machine without earlier raw inputs."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from build_fused_frequency import AREA
from check_flat_sorted_source import env
from check_frequency_bank_source import saved
from check_ordered_catalog_cut_source import stock
from check_ordered_catalog_source import HOST,ROOT
from ct_semantic_index import verified_journal
import frequency_bank_step as original
import fused_frequency_source as fused
from packed_digit_runs import require


FOLDER=AREA/'sabre16'
ISSUED=FOLDER/'spans'
PROGRAM=AREA/'approved/sabre/program.bin'
SPANS=AREA/'approved/host/fused-frequency-spans'
RESTORE=AREA/'approved/restore-host/fused-frequency-spans'


def plan_or_prove(prove):
    ISSUED.mkdir(exist_ok=True,parents=True)
    ref=fused.original('sabre',16)
    inp=FOLDER/'16-2.input';want=FOLDER/'16.expected'
    require(inp.read_bytes()==fused.tape([fused.frame(row,2) for row in ref.frames]) and
            want.read_bytes()==fused.journal(ref,2),'wrong approved raw/public material')
    marker=(AREA/'approved/sabre/marker').read_text().strip()
    mode='frequency-seal' if prove else 'frequency-plan'
    result=subprocess.run([SPANS,mode,PROGRAM,marker,inp,want,ISSUED],env=env(ROOT,10),capture_output=True,check=True)
    print(result.stdout.decode(),flush=True)


def native(args,*,ok=True):
    start=perf_counter()
    cp=subprocess.run([RESTORE,*args],env=env(ROOT,2),capture_output=True)
    require((cp.returncode==0)==ok,'wrong physical verifier result '+cp.stderr.decode(errors='replace')[-430:])
    if not ok:return None
    out=json.loads(cp.stdout);out['wall_seconds']=perf_counter()-start
    return out


def restored():
    ref=fused.original('sabre',56)
    image=(AREA/'approved/sabre/source.id').read_text().strip()
    seed=verified_journal(HOST,image,ISSUED/'receipt')
    require(seed==fused.journal(ref,2),'unregistered old fused receipt')
    delta=native(['frequency-delta',PROGRAM,ISSUED])
    origin=ref.views[-1]
    _,tr,_,_,_=fused.public('sabre')
    actual=verified_journal(HOST,tr.raw_image.hex(),original.original_receipt('sabre',3))
    require(actual==fused.journal(ref,3)[8:92],'unchanged original CPCARRY1 rejects next source semantics')
    folder=AREA/'restored';folder.mkdir(exist_ok=True)
    results={}
    for e,body in [(2,b'\0'),(3,b'\1'+fused.tape([fused.frame(ref.frames[2],2)]))]:
        v=ref.views[e-1];p=folder/f'{v.size}.tail';p.write_bytes(body)
        j=folder/f'{v.size}.expected';j.write_bytes(fused.journal(ref,e))
        full=folder/f'{v.size}.full';full.write_bytes(fused.tape([fused.frame(f,2) for f in ref.frames[:e]]))
        f=folder/f'{v.size}.full-journal'
        control=stock(['execute',PROGRAM,full,f],folder,f'{v.size}-full-execute',2)
        require(f.read_bytes()==j.read_bytes(),'wrong independently replayed complete guest')
        resume=native(['frequency-restore',PROGRAM,ISSUED,p,j])
        require(resume['output_sha256']==sha256(j.read_bytes()).hexdigest(),'different original result after resumption')
        results[v.size]=dict(full=control,from_genuine_split=resume,all_private_bytes=full.stat().st_size,tail_private_bytes=len(body))
    with TemporaryDirectory() as path:
        cold=Path(path)
        # These are the only two server-provided objects needed in addition
        # to the already registered binary and wanted suffix.
        for f in ('prefix.succinct','memory.delta'):shutil.copyfile(ISSUED/f,cold/f)
        require(native(['frequency-restore',PROGRAM,cold,folder/'16.tail',folder/'16.expected'])['output_sha256']
                ==sha256(seed).hexdigest(),'checkpoint needed an undeclared file')
        raw=bytearray((cold/'memory.delta').read_bytes());raw[-1]^=1
        (cold/'memory.delta').write_bytes(raw)
        native(['frequency-restore',PROGRAM,cold,folder/'16.tail',folder/'16.expected'],ok=False)
        shutil.copyfile(ISSUED/'memory.delta',cold/'memory.delta')
        other=ROOT/'large-original-source-2026-11-22/sabre/464/00000.lifted'
        shutil.copyfile(other,cold/'prefix.succinct')
        native(['frequency-restore',PROGRAM,cold,folder/'16.tail',folder/'16.expected'],ok=False)
    report=dict(delta=delta,stored_native_image_bytes=(ISSUED/'image.bin').stat().st_size,
                authentic_prefix_bytes=(ISSUED/'prefix.succinct').stat().st_size,
                installed_elf_package_bytes=PROGRAM.stat().st_size,results=results,end_native_frequency_pin=origin.pin.seal('frequency').hex(),
                new_source_signed_by_existing_original=True,new_fused_execution_proved=False,
                negatives=['changed original-data delta with previous Merkle claim','genuine prefix from another source image'])
    saved(folder/'report.json',report);print(json.dumps(report),flush=True)


if __name__=='__main__':
    if sys.argv[1]=='restore':restored()
    elif sys.argv[1] in ('plan','prove'):plan_or_prove(sys.argv[1]=='prove')
    else:raise ValueError('expected plan, prove or restore')
