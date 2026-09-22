"""Paired native measurements; all schemes keep every checkpoint and node."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SCHEMES = [(2,0,'flat'),(2,0,'nested'),(2,0,'nested8'),(2,0,'buffered'),
           (3,1,'buffered'),(3,2,'buffered'),(4,1,'flat'),(4,1,'nested'),
           (4,1,'buffered'),(4,2,'buffered'),(4,3,'buffered')]


def fingerprint():
    files = []
    for directory in [HERE]:
        files.extend((directory/'src').glob('*.rs'))
        files.append(directory/'Cargo.toml')
    files += [HERE/'Cargo.lock',Path(__file__).resolve()]
    return {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--lengths',type=int,nargs='+',default=[65536,531441,1000003,1048576,1594323])
    parser.add_argument('--repetitions',type=int,default=3)
    parser.add_argument('--record-bytes',type=int,default=8)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing results')
    status = subprocess.check_output(['git','status','--porcelain'],cwd=REPO,text=True)
    if status:
        raise SystemExit('Run from a clean committed worktree')
    assert args.repetitions > 0 and args.record_bytes >= 8 and min(args.lengths) > 1024
    env = os.environ.copy()
    toolchain = REPO/'tmp/research-toolchain'
    env['RUSTUP_HOME'] = str(toolchain/'rustup')
    env['CARGO_HOME'] = str(toolchain/'cargo')
    env['PATH'] = str(toolchain/'cargo/bin')+os.pathsep+env['PATH']
    build = subprocess.run(['cargo','build','--offline','--release','--manifest-path',str(HERE/'Cargo.toml')],env=env,text=True,capture_output=True,check=True)
    cpu = min(os.sched_getaffinity(0))
    binary = HERE/'target/release/ats-prefix-size-experiment'
    evidence = {'metadata': {
        'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'git_head': subprocess.check_output(['git','rev-parse','HEAD'],cwd=REPO,text=True).strip(),
        'git_status': status,
        'source_sha256': fingerprint(),
        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'rustc': subprocess.check_output(['rustc','-Vv'],env=env,text=True),
        'platform': platform.platform(), 'cpu_affinity': cpu,
        'cpu_info': subprocess.check_output(['lscpu'],text=True),
        'build_output': build.stderr,
        'schemes': SCHEMES,'lengths':args.lengths,'repetitions':args.repetitions,'record_bytes':args.record_bytes,
        'hash': 'SHA-384, branch hashes all child digests and all but last child size; node commitments are (total size,digest); one context/configuration/size wrapper per published checkpoint',
        'history': 'every raw checkpoint root plus all emitted immutable nodes; current wrapper cached; historical wrappers recomputed and separately timed; no global interning, disk I/O, signatures or record payload storage',
        'allocation': 'four separate Vec pools for 48/72/80/88-byte leaf/binary/ternary/quaternary nodes, tagged machine-word references; payload and vector capacity reported separately',
        'queries': '256 queries per mode, 8 verification repetitions, same endpoint/index RNG seed per paired run',
        'format': 'sized inclusion and explicit consistency closing programs; no canonical verifier timings in this experiment',
        'timing': 'single-threaded CPU-pinned processes, rotating scheme order; mean append and query times, not tail latency',
    }, 'runs': []}
    for rep in range(args.repetitions):
        for pos,n in enumerate(args.lengths):
            offset = (3*rep+pos) % len(SCHEMES)
            order = SCHEMES[offset:]+SCHEMES[:offset]
            for radix,levels,mode in order:
                before = time.monotonic()
                command = ['taskset','-c',str(cpu),str(binary),str(radix),str(levels),mode,str(n),str(22092026+rep),str(args.record_bytes)]
                measured = subprocess.run(command,cwd=REPO,text=True,capture_output=True,check=True)
                row = json.loads(measured.stdout)
                row['process_seconds'] = time.monotonic()-before
                row['repetition'] = rep
                evidence['runs'].append(row)
                assert fingerprint() == evidence['metadata']['source_sha256'], 'Measured source changed'
                args.output.parent.mkdir(parents=True,exist_ok=True)
                args.output.write_text(json.dumps(evidence,indent=2)+'\n')
                print(len(evidence['runs']),rep,n,radix,levels,mode,round(row['append_ns_per_record'],1),round(row['retained_payload_bytes']/2**20,2),flush=True)
    evidence['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    evidence['metadata']['source_verified_after_run'] = fingerprint() == evidence['metadata']['source_sha256']
    args.output.write_text(json.dumps(evidence,indent=2)+'\n')


if __name__ == '__main__':
    main()
