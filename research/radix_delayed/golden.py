"""Generate native SHA-384 fixtures from the independent direct tree formula."""
from functools import lru_cache
from hashlib import sha384
import json
from pathlib import Path
import model

HERE = Path(__file__).resolve().parent
DOMAIN = b'ATS-SIZED-PERSISTENT-BELT-V0\0'
CONTEXT = bytes([0x43])*32


def record(i):
    if i % 7 == 0:
        return b''
    if i % 5 == 0:
        return b'repeated arbitrary record'
    return i.to_bytes(8, 'big') + bytes([(31*i) % 256])*(i % 83)


@lru_cache(None)
def digest(node):
    if node.size == 1:
        data = record(node.start)
        return sha384(DOMAIN+CONTEXT+b'\x00'+len(data).to_bytes(8,'big')+data).digest()
    kids = node.children()
    tag = b'\x01' if len(kids) == 2 else b'\x03'
    assert len(kids) in (2, 3)
    return sha384(DOMAIN+CONTEXT+tag
                  + b''.join(x.size.to_bytes(8,'big') for x in kids)
                  + b''.join(digest(x) for x in kids)).digest()


def main():
    output = []
    for b in (2, 3):
        for mode in ('flat', 'nested'):
            sizes = list(range(130)) + [4096, 6561, 6562, 8192, 19683, 32768, 65536]
            rows = []
            for n in sizes:
                value = digest(model.root(n,b,mode,8)) if n else sha384(DOMAIN+CONTEXT+b'\x02').digest()
                rows.append({'size':n,'digest':value.hex()})
            output.append({'radix':b,'mode':mode,'roots':rows})
            digest.cache_clear()
    target = HERE/'native/fixtures/roots.json'
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(output, indent=2)+'\n')
    print(f'Wrote {sum(len(x["roots"]) for x in output)} independently computed roots.')


if __name__ == '__main__':
    main()
