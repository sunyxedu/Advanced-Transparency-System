"""Collect compiler/source provenance for the isolated hash encoding screen."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing results')
    status = subprocess.check_output(['git','status','--porcelain'],cwd=REPO,text=True)
    if status:
        raise SystemExit('Run from a clean committed worktree')
    env = os.environ.copy()
    root = REPO/'tmp/research-toolchain'
    env.update(RUSTUP_HOME=str(root/'rustup'),CARGO_HOME=str(root/'cargo'))
    env['PATH'] = str(root/'cargo/bin')+os.pathsep+env['PATH']
    build = subprocess.run(['cargo','build','--offline','--release','--manifest-path',str(HERE/'native/Cargo.toml')],env=env,text=True,capture_output=True,check=True)
    binary = HERE/'native/target/release/ats-canonical-hash-cost-screen'
    cpu = min(os.sched_getaffinity(0))
    files = [Path(__file__).resolve(),HERE/'native/Cargo.toml',HERE/'native/Cargo.lock',HERE/'native/src/main.rs',HERE/'native/vectors.json']
    for directory in [REPO/'research/radix_delayed/native',REPO/'research/radix_delayed/binary_reference']:
        files += list((directory/'src').glob('*.rs'))+[directory/'Cargo.toml']
    def fingerprints():
        return {str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
    metadata = {'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'git_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=REPO,text=True).strip(),
        'git_status':status,'source_sha256':fingerprints(),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
        'rustc':subprocess.check_output(['rustc','-Vv'],env=env,text=True),'build_output':build.stderr,
        'platform':platform.platform(),'cpu':cpu,'cpu_info':subprocess.check_output(['lscpu'],text=True),
        'scope':'hash-encoding microbenchmark only; canonical shape inference, complete log operations, memory and proof generation are not timed'}
    measured = subprocess.run(['taskset','-c',str(cpu),str(binary),'500000','9'],cwd=REPO,text=True,capture_output=True,check=True)
    result = json.loads(measured.stdout)
    assert fingerprints() == metadata['source_sha256']
    metadata['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    result['metadata'] = metadata
    args.output.write_text(json.dumps(result,indent=2)+'\n')


if __name__ == '__main__':
    main()
