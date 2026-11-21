"""Prepare independent sparse graph and genuine VM source intervals, then a fixed-depth linking claim."""

import argparse
import json
from pathlib import Path

from causal_graph_cells import Cut, Rules
from causal_graph_receipt import cap_input, expected, guest_input, source_segment
from packed_digit_runs import require


def prepare(a):
    meta, folder = json.loads(a.result.read_text()), a.artifacts
    image = bytes.fromhex(a.image.read_text().strip())
    oid = a.origin.encode()
    p = Rules(oid,bytes.fromhex(meta['policy']),(folder/'initial-vm.bin').read_bytes(),image,meta['graph_bits'])
    require((folder/'scope.bin').read_bytes() == p.scope, 'different original scope')
    a.out.mkdir(parents=True, exist_ok=True)
    cuts = [p.genesis] + [Cut.parse((folder/f'cut-{i}.bin').read_bytes()) for i in range(1,len(meta['cuts'])+1)]
    mode = 2 if meta.get('source_mode') == 'verified original cumulative halt receipt' else int(a.paused)
    roots = [(folder/'initial-root.bin').read_bytes()] + [(folder/f'root-{i}.bin').read_bytes() for i in range(1,len(cuts))]

    def put(label, pair):
        (a.out/(label+'.input')).write_bytes(pair[0])
        (a.out/(label+'.expected')).write_bytes(pair[1])

    for i in range(1,len(cuts)):
        patch = (folder/f'patch-{i}.bin').read_bytes()
        put(f'graph-{i}', (guest_input(p,oid,image,roots[i-1],roots[i],patch), expected(p,roots[i-1],roots[i])))
    segments, first = [], 0
    for last in a.source_ends:
        require(first < last < len(cuts), 'unknown source boundary')
        parts = [((folder/f'journal-{i}.bin').read_bytes(),(folder/f'source-{i}.cbor').read_bytes(),cuts[i])
                 for i in range(first+1,last+1)]
        put(f'source-{first}-{last}', source_segment(p,oid,image,mode,first,cuts[first],parts))
        segments.append((last,cuts[last]))
        first = last
    require(segments, 'empty covered source')
    graph_id = bytes.fromhex(a.graph_id.read_text().strip())
    source_id = bytes.fromhex(a.source_id.read_text().strip())
    put('cap', cap_input(p,oid,image,mode,graph_id,source_id,roots[1:],segments,cuts[first],
                         (folder/f'selected-{first}.bin').read_bytes()))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    for name in ('result','artifacts','image','graph-id','source-id','out'):
        cli.add_argument('--'+name,type=Path,required=True)
    cli.add_argument('--origin',required=True)
    cli.add_argument('--source-ends',type=int,nargs='+',required=True)
    cli.add_argument('--paused',action='store_true')
    prepare(cli.parse_args())
