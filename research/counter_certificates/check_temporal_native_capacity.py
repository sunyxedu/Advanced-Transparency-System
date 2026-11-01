#!/usr/bin/env python3
"""Allocation and historical-archive mass checks; no raw/signature benchmark."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,required=True)
    parser.add_argument('--evidence',type=Path,default=HERE/'temporal-native-capacity-evidence.json')
    args = parser.parse_args()
    files = [Path(__file__).resolve()]
    for root in (HERE/'native',REPO/'research/grouped_catalog/native'):
        files.extend(root.rglob('*.rs'))
        files.extend(p for p in (root/'Cargo.toml',root/'Cargo.lock') if p.exists())
    fingerprints = {str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(files))}
    result = dict(kind='temporal-native-complete-event-archive-capacity-screen',passed=False,
        source_tree_sha256=hashlib.sha256(json.dumps(fingerprints,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        source_files=len(fingerprints),
        changed_sources_sha256={p:h for p,h in fingerprints.items() if 'temporal' in p or 'shared_seed' in p or p.endswith('native/src/lib.rs')},
        binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        limits='Digest Events only; raw records, mapper, serialized wire and semantic signatures not integrated. Requested allocation sizes, not RSS or allocator overhead. Deterministic fixtures, no RNG validation or timing claim.',cases=[])
    try:
        configs = [(a,257,pattern) for a in (1,2,3) for pattern in ('hot','fresh','mixed')]
        configs += [(2,1025,pattern) for pattern in ('hot','fresh','mixed')]+[(3,4097,'fresh')]
        for a,n,pattern in configs:
            completed = subprocess.run([str(args.binary.resolve()),str(a),str(n),pattern],capture_output=True,text=True,check=True)
            assert not completed.stderr,completed.stderr
            case = json.loads(completed.stdout)
            assert case['every_append_capacity_matches'] and case['each_drop_matches']
            assert case['tables'] <= 3*n and case['historical_queries'] == 20 and case['extensions'] == 4
            result['cases'].append(case)
        for name,h in fingerprints.items():assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == h,name
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__,message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True,cases=len(result['cases']),evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
