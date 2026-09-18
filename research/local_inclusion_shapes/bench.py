"""Sequential client comparison, pinned to one CPU with rotated method order."""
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--lengths',type=int,nargs='+',default=[65536,531441,1000003,1048576,1594323])
    parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--record-bytes',type=int,default=8)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing measurements')
    assert args.repeats >= 1 and all(n > 1024 for n in args.lengths)
    binary = HERE/'native/target/release/ats-local-inclusion-experiment'
    roots = [HERE,HERE.parent/'compact_radix',HERE.parent/'radix_delayed']
    sources = [p for root in roots for p in root.rglob('*') if p.is_file()
               and 'target' not in p.parts and '__pycache__' not in p.parts
               and p.suffix in ('.rs','.py','.toml','.lock')]
    cpu = min(os.sched_getaffinity(0))
    output = {'metadata':{
        'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'platform':platform.platform(),'cpu_affinity':[cpu],
        'cpu_model':next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines()
                         if s.startswith('model name')),
        'rustc':subprocess.check_output(['rustc','--version','--verbose'],text=True),
        'git_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=REPO,text=True).strip(),
        'git_status':subprocess.check_output(['git','status','--short'],cwd=REPO,text=True),
        'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
        'source_sha256':{str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(sources)},
        'repeats':args.repeats,'record_bytes':args.record_bytes,
        'verification_scope':'same checkpoint, record and sibling digests for all three methods',
        'canonical_input_sharing':'both canonical methods use the identical proof vector',
        'excluded_from_verification':['source append','public program compilation','checkpoint lookup','proof generation','network parsing','signatures'],
    },'runs':[]}
    jobs = [(n,rep,profile) for n in args.lengths for rep in range(args.repeats)
            for profile in ('flat','nested0','nested8')]
    random.Random(19092026).shuffle(jobs)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    for n,rep,profile in jobs:
        row = json.loads(subprocess.check_output(['taskset','-c',str(cpu),str(binary),profile,str(n),str(18092026+rep),str(args.record_bytes)],text=True))
        row['repetition'] = rep
        output['runs'].append(row)
        temporary = args.output.with_suffix('.partial')
        temporary.write_text(json.dumps(output,indent=2)+'\n')
        temporary.replace(args.output)
        latest = next(q for q in row['queries'] if q['mode'] == 'last')
        print(f'{len(output["runs"]):2}/{len(jobs)} {profile:7} n={n:7} latest old/new '
              f'{latest["reconstructed_canonical_verification_ns"]:.1f}/{latest["direct_canonical_verification_ns"]:.1f} ns',flush=True)
    output['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    args.output.write_text(json.dumps(output,indent=2)+'\n')


if __name__ == '__main__':
    main()
