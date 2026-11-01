#!/usr/bin/env python3
"""Native component allocation accounting after the representation gate.

Build native/examples/shared_seed_capacity_screen first. This measures owned
allocation requests, not RSS, allocator overhead, timings or a complete log.
"""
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
    parser.add_argument('--evidence',type=Path,default=HERE/'shared-seed-native-capacity-evidence.json')
    args = parser.parse_args()
    files = [Path(__file__).resolve()]
    for root in (HERE/'native',REPO/'research/grouped_catalog/native'):
        files.extend(root.rglob('*.rs'))
        files.extend(p for p in (root/'Cargo.toml',root/'Cargo.lock') if p.exists())
    files = sorted(set(files))
    fingerprints = {str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    source_digest = hashlib.sha256(json.dumps(fingerprints,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    result = dict(kind='shared-seed-native-component-capacity-screen',passed=False,
                  source_tree_sha256=source_digest,source_files=len(files),
                  changed_sources_sha256={p:h for p,h in fingerprints.items() if 'shared_seed' in p or p.endswith('native/src/lib.rs')},
                  binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  limits='Input representatives/shared source excluded and reported separately. No complete historical log, certification, RNG validation, wall-time or RSS comparison.',
                  cases=[])
    try:
        for d,stride in ((1,1),(4,17),(5,1),(8,17),(65,1),(65,65536),(257,1),(1025,17),(8193,3),(65537,1)):
            completed = subprocess.run([str(args.binary.resolve()),str(d),str(stride)],capture_output=True,text=True,check=True)
            assert not completed.stderr,completed.stderr
            record = json.loads(completed.stdout)
            assert record['distinct'] == d and record['source_span'] == d*stride
            assert record['capacity_matches_allocator'] and record['drop_restores_live_bytes']
            assert record['retained_heap_bytes'] <= record['construction_peak_extra_bytes']
            if d > 4:
                assert record['detached_queries'] > 0 and record['owners'] > 0
                assert record['max_inverse_forward_calls'] <= d.bit_length()
            result['cases'].append(record)
        for p,h in fingerprints.items(): assert hashlib.sha256((REPO/p).read_bytes()).hexdigest() == h,p
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__,message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True,cases=len(result['cases']),evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
