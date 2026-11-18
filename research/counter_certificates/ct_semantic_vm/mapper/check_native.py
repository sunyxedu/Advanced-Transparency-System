"""Byte-for-byte comparison with the pinned CT WASM for its upstream golden leaf encodings."""

import argparse
from base64 import b64encode
import json
from pathlib import Path
import struct
import subprocess


def inputs(golden):
    rows=json.loads(golden.read_bytes())
    raws=[]
    for row in rows:
        original=bytes.fromhex(row['leaf_hex'])
        assert len(original)==row['byte_length']
        start=15 if row['entry_type']=='x509' else 47
        size=int.from_bytes(original[start-3:start],'big')
        raws.extend((original,original[2:],original[start:start+size]))
    return [*raws,b'',b'opaque log entry',raws[0]]


def mapped(binary, raws):
    frame=b''.join(struct.pack('<I',len(r))+r for r in raws)
    data=subprocess.check_output([binary],input=frame)
    at=0
    result=[]
    for _ in raws:
        size,leaves,count=struct.unpack_from('<III',data,at)
        stop=at+4+size
        assert leaves==1
        at+=12
        keys=[]
        for _ in range(count):
            length,=struct.unpack_from('<I',data,at)
            at+=4
            keys.append(data[at:at+length].decode('ascii'))
            at+=length
        assert at==stop
        result.append(sorted(set(keys)))
    assert at==len(data)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('native','wasm_host','wasm','golden'):
        p.add_argument(name,type=Path)
    args=p.parse_args()
    raws=inputs(args.golden)
    request=dict(Records=[b64encode(r).decode() for r in raws],Cuts=[len(raws)],Keys=['com.flowers-to-the-world.'])
    trusted=json.loads(subprocess.check_output([args.wasm_host,'produce',args.wasm],input=json.dumps(request).encode()))
    assert [r or [] for r in trusted['Mapped']]==mapped(args.native,raws)
    print(json.dumps(dict(records=len(raws),occurrences=sum(len(row or []) for row in trusted['Mapped']))))
