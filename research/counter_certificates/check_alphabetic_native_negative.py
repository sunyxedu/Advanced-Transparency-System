"""Exercise native interval rejection and the cold reader's original-source binding separately."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import alphabetic_source as service
import check_shared_window_service as controls
from ct_semantic_index import verified_journal


def run(case,root):
    s=controls.open128(case)
    a=service.Publisher(s)
    kinds=('ordinary','grouped')
    priors=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in kinds]
    data,expected=a.job(priors,menu=True)
    assert data==(root/case/'input').read_bytes() and expected==(root/case/'expected').read_bytes()
    witness=a.menu.witness()
    start=len(data)-len(witness)
    assert data[start:]==witness and a.menu.joins
    changes={}
    repeated=bytearray(data)
    repeated[start+4:start+12]=bytes(8)
    changes['reused_left_input']=repeated
    partial=bytearray(data)
    partial[-4:]=bytes(4)
    changes['incomplete_key_range']=partial
    env=dict(os.environ,RISC0_DEV_MODE='0')
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'input'
        result=Path(tmp)/'journal'
        cmd=[s.host,'execute',root/'alphabetic_source.bin',path,result,*(s.receipts[k] for k in kinds)]
        for bad in changes.values():
            path.write_bytes(bad)
            assert subprocess.run(cmd,env=env,capture_output=True).returncode!=0
        # Keep the authentic issuance assumptions and all topology, but change a real last-group digest.
        altered=bytearray(data)
        altered[start-1]^=1
        path.write_bytes(altered)
        subprocess.run(cmd,env=env,capture_output=True,check=True)
        detached=result.read_bytes()
        assert detached!=expected
        for (image,prior),k in zip(priors,kinds,strict=True):
            try:
                service.join_claims(k,s.trust,image.hex(),prior,detached,s.signature,s.notes)
            except ValueError:
                pass
            else:
                raise AssertionError("a different original semantic chain was accepted")
    return dict(rejected_native_layouts=list(changes),rejected_source_chain_bindings=list(kinds))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('root',type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.case,a.root),sort_keys=True))
