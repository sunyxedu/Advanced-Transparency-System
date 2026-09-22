"""Replay matched queries and count SHA-384 compression blocks, without timings."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time
import model

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
MASK = 2**64-1


def random(state):
    state ^= (state << 13) & MASK
    state ^= state >> 7
    state ^= (state << 17) & MASK
    return state


def blocks(length):
    return (length+17+127)//128


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing results')
    measurements = HERE.parent/'buffered_bagging/native/measurements-2026-09-22.json'
    data = json.loads(measurements.read_text())
    for name,digest in data['metadata']['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == digest,name
    fixed = len(model.DOMAIN)+32+1
    assert [blocks(fixed+56*b) for b in (2,3)] == [2,2]
    assert [blocks(1+48*b) for b in (2,3)] == [1,2]
    assert blocks(95) == 1
    files = [HERE/'model.py',HERE/'account.py',HERE/'test_model.py',
             HERE.parent/'buffered_bagging/model.py',HERE.parent/'hybrid_radix/model.py',
             HERE.parent/'radix_delayed/model.py',HERE.parent/'radix_delayed/mmb_reference.py']
    out = {'metadata': {
        'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'source_sha256':{str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
        'measurements_sha256':hashlib.sha256(measurements.read_bytes()).hexdigest(),
        'scope':'Exact SHA-384 compression-block and logical-wire accounting; not canonical native CPU or memory measurements',
        'checkpoint_wrapper':'one extra hash binds suite, context, arity profile, topology and n; computed when published, no claim of a stored extra hash per historical root',
        'old_encoding_branch_blocks':[2,2], 'canonical_branch_blocks':[1,2],
        'canonical_wrapper_blocks':1,
    },'runs':[]}
    for old in data['runs']:
        n,levels,kind = old['n'],old['ternary_levels'],old['mode']
        leaves,binary,ternary = old['node_counts']
        leaf_blocks = blocks(fixed+8+old['record_bytes'])
        row = {k:old[k] for k in ('n','seed','repetition','ternary_levels','mode')}
        row.update({'leaf_compression_blocks':leaves*leaf_blocks,
                    'old_branch_compression_blocks':2*(binary+ternary),
                    'canonical_branch_compression_blocks':binary+2*ternary,
                    'canonical_checkpoint_compression_blocks':n,'queries':[]})
        for q in old['queries']:
            if q['query'] == 'inclusion':
                row['queries'].append({'query':'inclusion','mode':q['mode'],
                    'old_verification_compression_blocks':leaf_blocks+2*q['mean_branches'],
                    'canonical_verification_compression_blocks':leaf_blocks+q['mean_siblings']+1,
                    'old_logical_bytes':q['mean_logical_bytes'],
                    'canonical_logical_bytes':8+48*q['mean_siblings']})
                continue
            delta,rng = q['delta'],old['seed']
            cut_sum = prefix_sum = joins_sum = bytes_sum = visits_sum = 0
            for _ in range(q['samples']):
                rng = random(rng)
                end = delta+1+rng % (n-delta)
                cut,prefix,joins = model.topology.base.common_cut(model.root(end-delta,levels,kind),model.root(end,levels,kind))
                cut_sum += len(cut)
                prefix_sum += prefix
                joins_sum += joins
                bytes_sum += 24+56*len(cut)+prefix+len(cut)+joins
                visits_sum += 2*joins+prefix+len(cut)
            count = q['samples']
            assert cut_sum/count == q['mean_cut']
            assert bytes_sum/count == q['mean_logical_bytes']
            assert visits_sum/count == q['mean_generation_node_visits']
            row['queries'].append({'query':'consistency','delta':delta,'samples':count,
                'mean_cut':cut_sum/count,'mean_old_prefix':prefix_sum/count,
                'mean_old_branch_hashes':joins_sum/count,
                'old_verification_compression_blocks':2*joins_sum/count,
                'canonical_verification_compression_blocks':(prefix_sum+cut_sum)/count,
                'old_logical_bytes':bytes_sum/count,'canonical_logical_bytes':8+48*cut_sum/count})
        out['runs'].append(row)
        if len(out['runs']) % 9 == 0:
            print('replayed',len(out['runs']),'of',len(data['runs']),flush=True)
    out['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    args.output.write_text(json.dumps(out,indent=2)+'\n')


if __name__ == '__main__':
    main()
