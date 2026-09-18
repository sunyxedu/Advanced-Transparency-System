"""Sequential, CPU-pinned benchmark runner; run without other local CPU jobs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import subprocess
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SCHEMES = ['mmb', 'binary_flat', 'binary_nested', 'ternary_flat', 'ternary_nested']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--lengths', type=int, nargs='+', default=[65536,531441,1000003,1048576,1594323])
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--record-bytes', type=int, default=8)
    parser.add_argument('--schemes', nargs='+', choices=SCHEMES, default=SCHEMES)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing measurement evidence')
    assert args.repeats >= 1 and all(n > 1024 for n in args.lengths)
    binary = HERE/'target/release/ats-compact-radix-experiment'
    cpu = min(os.sched_getaffinity(0))
    sources = [p for root in (HERE,HERE.parent/'radix_delayed') for p in root.rglob('*') if p.is_file()
               and 'target' not in p.parts and '__pycache__' not in p.parts
               and p.suffix in ('.rs','.py','.toml','.lock')]
    metadata = {
        'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'platform':platform.platform(), 'cpu_affinity':[cpu],
        'cpu_model':next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines()
                         if s.startswith('model name')),
        'rustc':subprocess.check_output(['rustc','--version','--verbose'],text=True),
        'git_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=REPO,text=True).strip(),
        'git_status':subprocess.check_output(['git','status','--short'],cwd=REPO,text=True),
        'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
        'source_sha256':{str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(sources)},
        'record_bytes':args.record_bytes, 'repeats':args.repeats,
        'samples_per_query_mode':256, 'verification_repetitions':8,
        'allocation_policy':'Vec growth; no pre-reservation',
        'memory_scope':'compact profiles retain only mountain hashes and live manager buffers; no historical root array; mmb retains materialized history',
        'exclusions':['record payload retention','root signatures','network transport','allocator bookkeeping','process RSS'],
    }
    output = {'metadata':metadata,'runs':[]}
    jobs = [(n,rep,scheme) for n in args.lengths for rep in range(args.repeats) for scheme in args.schemes]
    random.Random(18092026).shuffle(jobs)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    for n,rep,scheme in jobs:
        cmd = ['taskset','-c',str(cpu),str(binary),scheme,str(n),str(18092026+rep),str(args.record_bytes)]
        row = json.loads(subprocess.check_output(cmd,text=True))
        row['repetition'] = rep
        output['runs'].append(row)
        temporary = args.output.with_suffix('.partial')
        temporary.write_text(json.dumps(output,indent=2)+'\n')
        temporary.replace(args.output)
        print(f'{len(output["runs"]):2}/{len(jobs)} {scheme:15} n={n:7} append={row["append_ns_per_record"]:8.1f} ns '
              f'payload={row["retained_payload_bytes"]/2**20:7.2f} MiB',flush=True)
    output['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    args.output.write_text(json.dumps(output,indent=2)+'\n')


if __name__ == '__main__':
    main()
