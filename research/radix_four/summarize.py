"""Verify raw provenance and report paired counts, without CPU-time claims."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def main():
    path = HERE/'screen-results-2026-09-22.json'
    data = json.loads(path.read_text())
    for name, expected in data['metadata']['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == expected, name
    assert len(data['inventories']) == len(data['streams']) == 28
    assert len(data['queries']) == 196
    streams = []
    base = next(x for x in data['streams'] if x['low_radix']==2 and x['kind']=='flat')
    for x in data['streams']:
        counts = {int(k):v for k,v in x['emitted_node_counts'].items()}
        assert sum(counts.values()) == x['emitted_nodes']
        assert counts[0] == x['n']
        payload = 48*counts[0]+8*x['n']+sum((56+8*b)*v for b,v in counts.items() if b)
        assert payload == x['emitted_packed_payload_bytes']
        blocks = sum(((1+48*b+17+127)//128)*v for b,v in counts.items() if b)
        assert blocks == x['branch_compression_blocks']
        assert x['checkpoint_wrapper_blocks'] == x['n']
        streams.append({k:x[k] for k in ('low_radix','low_levels','kind','n')} | {
            'payload_ratio_to_binary_flat':payload/base['emitted_packed_payload_bytes'],
            'branch_and_wrapper_block_ratio_to_binary_flat':(blocks+x['n'])/(base['branch_compression_blocks']+base['n']),
            'prefix_size_encoding_has_same_block_counts':x['low_radix'] in (2,3,4),
        })
    queries = []
    for n in sorted({x['n'] for x in data['queries']}):
        rows = [x for x in data['queries'] if x['n']==n]
        base = next(x for x in rows if x['low_radix']==2 and x['kind']=='flat')
        for x in rows:
            queries.append({k:x[k] for k in ('low_radix','low_levels','kind','n')} | {
                k+'_ratio_to_binary_flat':x[k]/base[k] for k in (
                    'current_mean_siblings','current_mean_branch_blocks',
                    'historical_mean_siblings','historical_mean_branch_blocks',
                    'one_append_mean_cut','one_append_mean_closure_and_wrapper_blocks')})
    out = {'raw_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
           'scope':'symbolic and emitted-node counts, not native CPU or allocation measurements',
           'baseline':'matched binary flat at the same endpoint and identical queries',
           'stream_ratios':streams,'query_ratios':queries}
    print(json.dumps(out,indent=2))


if __name__ == '__main__':
    main()
