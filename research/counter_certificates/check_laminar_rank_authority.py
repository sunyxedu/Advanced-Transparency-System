"""Reject altered original CARRY data and raw cutoff pins using genuine signed input artifacts."""

from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from carry_splice_reader import unpack
from check_carry_splice_source import assets
from external_prefix_caps import encode,decode
from laminar_rank_log import read
from laminar_rank_source import build,routed,source_rows
from packed_digit_runs import require
from public_repair_service import wire


def case_test(case):
    name,_,cfg,_,dates,*_=assets(case)
    folder=Path('tmp/rolling-carry-catalog-2026-11-25')/name
    def load(i):
        _,_,cert,n,cols,words,tiles,_,sig=unpack((folder/f'{i}.delta').read_bytes())
        return cert,[n,cols,words,tiles],sig
    early,frame,signature=load(1)
    later,_,_=load(2)
    cuts,external=source_rows(cfg,[early,signature,[frame]])
    owner,pins=build(cuts,'mixed')
    n=dates[0]; k=b'!!unknown-causal-source!!'; pin=pins[0]
    proof=owner.prove(pin,routed(k),0,n,False,[])
    require(read(pin,routed(k),0,n,False,proof,owner.codec)==[],'wrong genuine absence')
    question=[1,n,pin.raw_root,k,0,n,False,False]
    original=[b'LMRcold1','mixed',early,signature,[frame],proof]
    bad={}
    def variant(label,change_q,mutation):
        q=deepcopy(question);p=deepcopy(original)
        mutation(q if change_q else p)
        bad[label]=(q,p)
    variant('unrelated-valid-stock-receipt',False,lambda p:p.__setitem__(2,later))
    variant('held-old-raw-root',True,lambda q:q.__setitem__(2,bytes(32)))
    variant('genuine-later-cutoff',True,lambda q:q.__setitem__(1,dates[1]))
    variant('held-mark-root',True,lambda q:q.append(['mixed',pin.count,bytes(32)]))
    variant('held-mark-profile',True,lambda q:q.append(['sample',pin.count,pin.root]))
    def bad_leaf(p):
        hashes=p[4][0][2]
        p[4][0][2]=bytes([hashes[0]^1])+hashes[1:]
    variant('altered-original-mapped-hash',False,bad_leaf)
    def bad_owner(p):
        cols=p[4][0][1]
        cols[-1][0]=b'zzzzzz-falsified-owner'
        cols.sort()
    variant('unapproved-name-body',False,bad_owner)
    def wrong_origin(p):
        other='sabre464' if case=='go' else 'go144'
        p[3]=unpack((folder.parent/other/'1.delta').read_bytes())[-1]
    variant('unrelated-real-operator-signature',False,wrong_origin)
    def bad_sig(p):
        if case=='go':
            signed=bytearray(p[3][0])
            signed[-8]=ord('A') if signed[-8]!=ord('A') else ord('B')
            p[3][0]=bytes(signed)
        else:
            p[3][0]['timestamp']+=1
    variant('altered-original-signature-or-message',False,bad_sig)
    result={}
    with TemporaryDirectory() as tmp:
        d=Path(tmp); config=d/'config';request=d/'request';config.write_bytes(encode(cfg))
        cmd=[sys.executable,Path(__file__).with_name('laminar_rank_source.py').resolve(),config,request]
        request.write_bytes(encode(question))
        actual=subprocess.run(cmd,input=wire(original),capture_output=True,cwd=d,check=True)
        require(decode(actual.stdout)==[external,[]],'unlicensed cold source')
        request.write_bytes(encode([*question,['mixed',pin.count,pin.root]]))
        actual=subprocess.run(cmd,input=wire(original),capture_output=True,cwd=d,check=True)
        require(decode(actual.stdout)==[external,[]],'genuine exact earlier auxiliary root changed')
        direct=[b'LMRcold1','direct',early,signature,[frame],[[],b'']]
        actual=subprocess.run(cmd,input=wire(direct),capture_output=True,cwd=d,check=True)
        require(decode(actual.stdout)==[external,[]],'direct control failed the same fixed auxiliary root')
        for label,(q,p) in bad.items():
            request.write_bytes(encode(q))
            proc=subprocess.run(cmd,input=wire(p),capture_output=True,cwd=d)
            require(proc.returncode!=0,label+' accepted')
            result[label]=proc.stderr.decode(errors='replace').splitlines()[-1][:180]
    return dict(held=n,signed_size=external,old_receipt_sha256=sha256(early).hexdigest(),rejects=result)


if __name__=='__main__':
    report={k:case_test(k) for k in ('sabre','go')}
    p=Path('tmp/laminar-rank-marks-2026-11-25/authority.json');p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(report,indent=2)+'\n');print(report)
