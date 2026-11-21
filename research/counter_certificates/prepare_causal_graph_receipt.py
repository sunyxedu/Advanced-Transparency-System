"""Encode the same Python-checked causal graph for the independent RISC Zero program."""

import argparse
import json
from pathlib import Path

from causal_graph_cells import Cut, Rules
from causal_graph_receipt import expected, guest_input
from packed_digit_runs import require


def prepare(a):
    meta = json.loads(a.result.read_text())
    target = a.artifacts
    image = bytes.fromhex(a.source_image.read_text().strip())
    vm = (target/'initial-vm.bin').read_bytes()
    origin = a.origin.encode()
    p = Rules(origin, bytes.fromhex(meta['policy']), vm, image, meta['graph_bits'])
    require(p.scope == (target/'scope.bin').read_bytes(), 'original source or origin differs from the checked graph')
    extent = len(meta['cuts'])
    end = extent if a.end is None else a.end
    require(0 <= a.start < end <= extent and (end == a.start+1 or a.start == 0 and end == extent),
            'saved individual patch or full genesis interval required')
    old = (target/(f'root-{a.start}.bin' if a.start else 'initial-root.bin')).read_bytes()
    new = (target/f'root-{end}.bin').read_bytes()
    patch = (target/(f'patch-{end}.bin' if end == a.start+1 else 'merged.bin')).read_bytes()
    sources, cut = [], None
    if a.source_count:
        require(a.start == 0 and 0 < a.source_count <= end, 'original-source coverage must start at genesis')
        sources = [((target/f'journal-{i}.bin').read_bytes(), (target/f'source-{i}.cbor').read_bytes())
                   for i in range(1, a.source_count+1)]
        cut = Cut.parse((target/f'cut-{a.source_count}.bin').read_bytes())
    a.input.write_bytes(guest_input(p,origin,image,old,new,patch,sources))
    a.expected.write_bytes(expected(p,old,new,frame=a.source_count,cut=cut))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    for name in ('result','artifacts','source-image','input','expected'):
        cli.add_argument('--'+name, type=Path, required=True)
    cli.add_argument('--origin', required=True)
    cli.add_argument('--start', type=int, default=0)
    cli.add_argument('--end', type=int)
    cli.add_argument('--source-count', type=int, default=0)
    prepare(cli.parse_args())
