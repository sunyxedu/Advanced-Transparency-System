"""Compare the resolved STARK with a separately approved stock Groth16 wrapper of the identical source statement."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from check_derived_source_cut import pack,unpack
from check_source_cut_batch import CASES,read_direct,verify_packet
from check_source_extension import pinned
from packed_digit_runs import require


def run(case,root,base,repeats,wrap):
    _,cuts=CASES[case]
    folder=base/case;program=base/'receipt-backends'
    image=(base/'source_cut_batch.id').read_text().strip()
    trust,_,_,_=pinned(case,root);core=min(os.sched_getaffinity(0))
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/'ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()))
    env.pop('RISC0_DEV_MODE',None)
    def checked(tool_args,*,pin=False):
        return subprocess.run([program,*tool_args],env=env,check=True,capture_output=True,text=True,
                              preexec_fn=(lambda:os.sched_setaffinity(0,{core})) if pin else None)
    def parse(host,approved,path):
        with TemporaryDirectory() as tmp:
            out=Path(tmp)/'journal'
            check=checked(['verify',approved,'groth16',path,out])
            require(check.returncode==0,'genuine signed receipt did not verify')
            return out.read_bytes()
    def outcome(packet,backend,child,requested):
        extra={} if backend=='stark' else dict(verifier=parse)
        if child:return verify_packet(case,requested,packet,image,root,**extra)[0]
        return read_direct(case,requested,packet,root,**extra)
    results={}
    for item,stark,approved in [('child',folder/'child.receipt',image),('parent',folder/'parent',trust.raw_image.hex())]:
        wrapped=folder/(item+'.groth16');log=folder/('wrap-'+item+'.log')
        if wrap and not wrapped.is_file():
            pending=folder/(item+'.pending')
            completed=checked(['wrap',approved,stark,pending])
            pending.replace(wrapped)
            log.write_text(completed.stdout)
        both=checked(['bench',approved,stark,wrapped,str(repeats)],pin=True)
        timings={'stark':[],'groth16':[]}
        for line in both.stdout.splitlines():
            mode,nanos=line.split();timings[mode].append(int(nanos))
        assert all(len(v)==repeats for v in timings.values())
        for tag,file in [('stark',wrapped),('groth16',stark)]:
            with TemporaryDirectory() as temp:
                bad=subprocess.run([program,'verify',approved,tag,file,Path(temp)/'rejected'],capture_output=True)
                assert bad.returncode!=0
        results[item]=dict(verified_same_journal=True,stark_receipt_bytes=stark.stat().st_size,groth16_receipt_bytes=wrapped.stat().st_size,
                           groth16_sha256=sha256(wrapped.read_bytes()).hexdigest(),wrapping=log.read_text().strip(),
                           pinned_crypto_verify_median_ns={k:int(median(v)) for k,v in timings.items()})
    actual={}
    for role,stem in [('child','certified-all'),('child','certified-last'),('parent','direct-joint'),('parent','direct-dense'),
                      ('parent','direct-shared-single')]:
        old=(folder/stem).read_bytes();obj=unpack(old);obj[1]=(folder/(role+'.groth16')).read_bytes();new=pack(obj)
        selected=cuts[-1:] if stem=='certified-last' else cuts
        old_answer=outcome(old,'stark',role=='child',selected)
        begin=perf_counter();wrapped=outcome(new,'groth16',role=='child',selected);wall=perf_counter()-begin
        assert wrapped==old_answer
        (folder/(stem+'.groth16.wire')).write_bytes(new)
        actual[stem]=dict(stark_bytes=len(old),groth16_bytes=len(new),verified_rows=len(wrapped),detached_seconds=wall)
    return dict(case=case,approved_backend_is_external=True,core=core,repetitions_each=repeats,receipts=results,cold=actual)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=tuple(CASES))
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--base',type=Path,default=Path('tmp/batch-source-cut-2026-11-22'))
    p.add_argument('--repeats',type=int,default=21);p.add_argument('--wrap',action='store_true')
    a=p.parse_args();print(json.dumps(run(a.case,a.root,a.base,a.repeats,a.wrap),sort_keys=True))
