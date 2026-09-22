"""Paired direct-boundary / fused-explicit queries on the same retained archive."""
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
        files.extend((directory/'src').rglob('*.rs'))
        files.append(directory/'Cargo.toml')
    files += [HERE.parents[1]/'guided_prefix/native/src'/f'{name}.rs' for name in ['archive','hash','manager','profile','program','proof','query']]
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
    build = subprocess.run(['cargo','build','--offline','--release','--bin','compare','--manifest-path',str(HERE/'Cargo.toml')],env=env,text=True,capture_output=True,check=True)
    cpu = min(os.sched_getaffinity(0))
    binary = HERE/'target/release/compare'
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
        'queries': '256 queries for each increment 1,16,1024,N/2; six paired rounds with eight verification repetitions each; both protocols use the same archive and endpoints',
        'format': 'reference sized cut and postorder programs emitted during a single refinement traversal using return frames; candidate fixed sized cut only, direct LCA reductions; both authenticate the same roots and perform the same hash joins',
        'timing': 'CPU pinned, rotating profile order; each history case has all six orders of original, fused and boundary generators, plus balanced verifier order; each reported query time is the median of six round means; proof allocation included, destruction outside generation window; parsing measured separately only for boundary format; no tail-latency inference',
    }, 'runs': []}
    previous_path = HERE.parents[1]/'prefix_sizes/native/measurements-2026-09-22.json'
    previous = json.loads(previous_path.read_text())
    references = {(x['low_radix'],x['low_levels'],x['mode'],x['n'],x['seed']):x for x in previous['runs']}
    evidence['metadata']['previous_measurements_sha256'] = hashlib.sha256(previous_path.read_bytes()).hexdigest()
    for rep in range(args.repetitions):
        for pos,n in enumerate(args.lengths):
            offset = (3*rep+pos) % len(SCHEMES)
            order = SCHEMES[offset:]+SCHEMES[:offset]
            for radix,levels,mode in order:
                before = time.monotonic()
                command = ['taskset','-c',str(cpu),str(binary),str(radix),str(levels),mode,str(n),str(22092026+rep),str(args.record_bytes)]
                measured = subprocess.run(command,cwd=REPO,text=True,capture_output=True,check=True)
                row = json.loads(measured.stdout)
                reference = references[(radix,levels,mode,n,22092026+rep)]
                for field in ['root_digest','node_counts','node_capacities','retained_payload_bytes','allocated_bytes','internal_hashes','branch_compression_blocks','max_append_hashes','max_append_branch_blocks','stack_ops','max_stack_ops']:
                    assert row[field] == reference[field], (field,row[field],reference[field])
                old_queries = {x['delta']:x for x in reference['queries'] if x['query']=='consistency'}
                for query in row['queries']:
                    for field in ['samples','mean_cut','max_cut','mean_closure_blocks','mean_logical_bytes']:
                        assert query[field] == old_queries[query['delta']][field], (field,query)
                row['previous_native_counts_and_roots_match'] = True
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
