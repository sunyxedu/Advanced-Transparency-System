"""Independent SHA-384 fixtures from the previously frozen Python topology."""
import functools
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('buffered_fixture_model', HERE.parent/'model.py')
model = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = model
spec.loader.exec_module(model)
PREFIX = b'ATS-SIZED-PERSISTENT-BELT-V0\0'+bytes([0x43])*32


def record(i):
    if i % 7 == 0:
        return b''
    if i % 5 == 0:
        return b'repeated arbitrary record'
    return i.to_bytes(8, 'big')+bytes([(31*i) % 256])*(i % 83)


@functools.lru_cache(None)
def digest(node):
    if node.size == 1:
        data = record(node.start)
        return hashlib.sha384(PREFIX+b'\0'+len(data).to_bytes(8, 'big')+data).digest()
    children = node.children()
    assert len(children) in (2, 3)
    preimage = PREFIX+bytes([1 if len(children) == 2 else 3])
    preimage += b''.join(x.size.to_bytes(8, 'big') for x in children)
    preimage += b''.join(digest(x) for x in children)
    return hashlib.sha384(preimage).digest()


def main():
    output = HERE/'fixtures/roots.json'
    if output.exists():
        raise SystemExit('Refusing to overwrite existing fixtures')
    lengths = list(range(1, 130))+[255,256,257,511,512,513,2186,2187,2188,4095,4096,4097,8192,16384]
    fixtures = []
    for levels in range(5):
        profile = model.Profile(levels)
        for kind in ('flat', 'nested', 'nested8', 'buffered'):
            mode, limit, buffered = ('flat' if kind == 'flat' else 'nested', 8 if kind == 'nested8' else 0, kind == 'buffered')
            def root(n):
                return model.root(n, profile, mode, limit, buffered)
            roots = [{'size': 0, 'digest': hashlib.sha384(PREFIX+b'\2').hexdigest()}]
            for n in lengths:
                tree = root(n)
                paths = []
                for i in sorted({0,n//2,n-1}):
                    siblings, branches = model.base.profile_path(tree,i)
                    paths.append({'index': i, 'siblings': siblings, 'branches': branches})
                histories = []
                for m in sorted({n//2,n-1}-{0}):
                    cut, prefix, _ = model.base.common_cut(root(m),tree)
                    histories.append({'old': m, 'cut': len(cut), 'old_prefix': prefix})
                roots.append({'size': n, 'digest': digest(tree).hex(), 'paths': paths, 'histories': histories})
            fixtures.append({'ternary_levels': levels, 'mode': kind, 'roots': roots})
            print(levels,kind,len(roots),flush=True)
        digest.cache_clear()
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(fixtures,separators=(',',':'))+'\n')


if __name__ == '__main__':
    main()
