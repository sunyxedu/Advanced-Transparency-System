"""Attribute verified cold-message bytes to the actual receipt/context and its query packet under each codec."""

import argparse
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path

from check_extension_crossover import brotli_bytes
from check_native_crossover import AREA
import external_prefix_caps as caps
from native_crossover_reader import RANGE,SORTED
import shared_window_codec as codec


@lru_cache(maxsize=32)
def receipt_component(data):
    sw,_=codec.encode(data)
    return dict(literal=len(data),sha256=sha256(data).hexdigest(),standalone_sw=len(sw),
                standalone_brotli11=len(brotli_bytes(data,compress=True)))


@lru_cache(maxsize=32)
def context_size(tag,cert,signature,prior):
    # Empty query bodies are only an accounting convention for a complete message's context.
    fields=[tag,cert,signature,[prior,[]] if prior is not None else []]
    z,_=codec.encode(fields)
    return len(z),4+len(brotli_bytes(caps.encode(fields),compress=True))


def ledger(area):
    prices={}
    for f in sorted(area.glob('*/*/*.sw')):
        z=f.read_bytes()
        br_path=f.with_suffix('.br11')
        if not br_path.is_file():
            continue
        br=br_path.read_bytes()
        assert br[:4]==b'QXbr'
        fields=codec.decode(z)
        assert fields==caps.decode(brotli_bytes(br[4:],compress=False))
        tag,cert,signed,body=fields
        native=body[0] if tag in (RANGE,SORTED) else None
        zc,bc=context_size(tag,cert,signed,native)
        prices[str(f.relative_to(area).with_suffix(''))]=dict(
            receipt=receipt_component(cert),signed_link=len(signed),additional_native_endpoint=len(native or b''),
            sw=dict(full=len(z),context=zc,full_minus_context=len(z)-zc),
            brotli11=dict(full=len(br),context=bc,full_minus_context=len(br)-bc))
    result=dict(interpretation='Accounting at original full-wire codecs. Standalone context or receipt omits query evidence.',
                actual_message_types=prices)
    (area/'components.json').write_text(json.dumps(result,indent=2)+'\n')
    return len(prices)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['sabre','go'])
    p.add_argument('end',type=int)
    p.add_argument('--out',type=Path,default=AREA)
    a=p.parse_args()
    print(ledger(a.out/a.case/str(a.end)))
