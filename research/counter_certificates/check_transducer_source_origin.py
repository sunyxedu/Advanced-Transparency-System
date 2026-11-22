"""Reproduce the exact deployed CT and Go WASMs before attributing their source-level state observations."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from packed_digit_runs import require
from wasm_state_profile import PIN,UPSTREAM


def check(out):
    go=shutil.which('go') or '/usr/local/go/bin/go';records={}
    with TemporaryDirectory(dir=out) as temp:
        c=Path(temp)/'src';c.mkdir()
        require(subprocess.check_output(['git','-C',UPSTREAM,'rev-parse','HEAD'],text=True).strip()==PIN,
                'different public upstream revision')
        subprocess.run(['git','-C',UPSTREAM,'diff','--quiet',PIN,'--'],check=True)
        # The preserved shallow partial clone need not serve all repository history to another clone.
        # Copy its local VCS build metadata and only its real tracked checkout files.
        shutil.copytree(UPSTREAM/'.git',c/'.git')
        for name in subprocess.check_output(['git','-C',UPSTREAM,'ls-files','-z']).split(b'\0'):
            if not name:continue
            rel=Path(os.fsdecode(name));actual=UPSTREAM/rel
            if actual.is_file():
                dst=c/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(actual,dst)
        subprocess.run(['git','-C',c,'diff','--quiet',PIN,'--'],check=True)
        # The published build info has vcs.modified=true. This untracked text changes only that provenance flag.
        (c/'reproducibility-marker').write_text('no Go code in this untracked marker\n')
        env=dict(os.environ,GOWORK='off',GOPROXY='off',GOARCH='wasm',GOOS='wasip1',CGO_ENABLED='0',GOTOOLCHAIN='go1.27.4')
        for case,folder in (('sabre','ct'),('go','sumdb')):
            _,trust,_,_,_,_=config(case);dst=Path(temp)/(folder+'.wasm');package=c/'vindex/mapfn/examples'/folder
            subprocess.run([go,'build','-mod=readonly','-trimpath','-ldflags=-buildid=','-buildmode=c-shared','-o',dst.resolve(),'.'],
                           cwd=package,env=env,check=True)
            h=sha256(dst.read_bytes()).hexdigest();require(h==trust.policy.hex(),'the controlled original build differs from the installed policy')
            records[case]=dict(exact_original_wasm=h,source=PIN,source_file=sha256((package/'main.go').read_bytes()).hexdigest(),
                               sdk=sha256((c/'vindex/mapfn/sdk/sdk.go').read_bytes()).hexdigest(),
                               module_file=sha256((c/'go.mod').read_bytes()).hexdigest(),
                               toolchain=subprocess.check_output([go,'version'],cwd=c,env=env,text=True).strip())
    (out/'source-origins.json').write_text(json.dumps(records,indent=2)+'\n');return records


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('out',type=Path);a=cli.parse_args();print(check(a.out.resolve()))
