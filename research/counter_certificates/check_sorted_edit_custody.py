"""Check genuine guest inputs, named authority pins and all interval-scan dependencies."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from sorted_edit_edges import prefix_schedule


def scan():
    cases=[]
    for n in [*range(1,101),127,128,129,270,1024,1025,65536]:
        joins,depth=prefix_schedule(n)
        actual={(i,i+1):0 for i in range(n)}
        for left,right in joins:
            assert left in actual and right in actual and left[1]==right[0]
            result=left[0],right[1]
            assert result not in actual
            actual[result]=1+max(actual[left],actual[right])
        assert depth==[actual[0,k] for k in range(1,n+1)]
        assert len(joins)==2*n-n.bit_count()-n.bit_length() and max(depth)<=2*(n-1).bit_length()
        if n>=127:
            cases.append(dict(issuances=n,joins=len(joins),depth=max(depth)))
    return cases


def invalids(root):
    home=root/'go/144'
    edits=home/'from128'
    m=json.loads((edits/'job.json').read_bytes())
    base=(edits/'input').read_bytes()
    q=105+4+int.from_bytes(base[105:109],'big')
    assert base[:8]==b'EBinput1' and base[104]==1 and base[q:q+4]==b'\0\0\0\1'
    w=base.index(b'BEedit01',q)
    def flip(data,i):
        b=bytearray(data);b[i]^=1;return bytes(b)
    def fixture(d,name,data,parents=None):
        j=json.loads((d/'job.json').read_bytes())
        return name,data,j['assumptions'] if parents is None else parents,j
    jobs=[
        fixture(edits,'changed_prior_program',flip(base,8)),
        fixture(edits,'wrong_old_raw_peak',flip(base,q+4)),
        fixture(edits,'wrong_old_cut_catalogue',flip(base,q+36)),
        fixture(edits,'changed_old_reference',flip(base,w+12+9)),
        fixture(edits,'trailing_edit_input',base+b'!'),
    ]
    recursive=home/'g20'
    datum=(recursive/'input').read_bytes()
    assert datum[104]==2
    jobs.append(fixture(recursive,'different_recursive_authority',flip(datum,40)))
    jobs.append(fixture(recursive,'different_recorded_bootstrap',flip(datum,8)))
    close=home/'closed-raw'
    datum=(close/'input').read_bytes()
    jobs.append(fixture(close,'different_join_image',flip(datum,8)))
    jobs.append(fixture(close,'different_terminal_origin',flip(datum,len(datum)-1)))
    # Both pieces have genuine proofs even though their boundaries do not meet.
    join=home/'e02'
    meta=json.loads((join/'job.json').read_bytes())
    header=(join/'input').read_bytes()[:72]
    from monotone_graph import field
    pieces=[home/'edge-0-1',home/'edge-2-3']
    jobs.append(fixture(join,'two_genuine_nonadjacent_edges',header+b''.join(field((p/'expected').read_bytes()) for p in pieces),
                        [p/'receipt' for p in pieces]))
    report=[]
    env=dict(os.environ,RISC0_DEV_MODE='0',RISC0_SERVER_PATH=str(Path('tmp/ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()))
    with TemporaryDirectory() as temp:
        f=Path(temp)/'input'
        for name,data,parents,control in jobs:
            f.write_bytes(data)
            p=subprocess.run([control['host'],'execute',control['binary'],f,Path(temp)/'journal',*parents],
                             env=env,capture_output=True)
            log=p.stdout+p.stderr
            assert p.returncode!=0 and (b'guest' in log.lower() or b'assumption' in log.lower()),(name,log[-800:])
            report.append(dict(test=name,result='rejected',log_sha256=sha256(log).hexdigest()))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(dict(schedule=scan(),integrity=invalids(a.root)),sort_keys=True))
