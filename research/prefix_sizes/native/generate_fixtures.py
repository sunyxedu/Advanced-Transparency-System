"""Independent prefix-size roots and symbolic shapes for native checking."""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('prefix_native_fixture_model',HERE.parent/'model.py')
model = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = model
spec.loader.exec_module(model)
CONTEXT = bytes([0x43])*32


def record(i):
    if i % 7 == 0:
        return b''
    if i % 5 == 0:
        return b'repeated arbitrary record'
    return i.to_bytes(8,'big')+bytes([(31*i)%256])*(i%83)


def main():
    output = HERE/'fixtures/roots.json'
    if output.exists():
        raise SystemExit('Refusing to overwrite existing fixtures')
    lengths = list(range(130))+[255,256,257,511,512,513,1023,1024,1025,4095,4096,4097,8192,16384]
    profiles = [(2,0),(3,1),(3,2),(4,1),(4,2),(4,3)]
    counts = json.loads((HERE.parent.parent/'radix_four/screen-results-2026-09-22.json').read_text())['streams']
    fixtures = []
    records = [record(i) for i in range(max(lengths))]
    for radix,levels in profiles:
        for kind in model.topology.KINDS:
            p = model.Prover(CONTEXT,radix,levels,kind,records)
            roots = []
            for n in lengths:
                paths,histories = [],[]
                if n:
                    for i in sorted({0,n//2,n-1}):
                        siblings,branches,blocks = model.topology.profile_path(p.root(n),i)
                        paths.append({'index':i,'siblings':siblings,'branches':branches,'blocks':blocks})
                    for m in sorted({n//2,n-1}-{0}):
                        cut,prefix,_ = model.topology.common_cut(p.root(m),p.root(n))
                        histories.append({'old':m,'cut':len(cut),'old_prefix':prefix})
                roots.append({'size':n,'digest':p.checkpoint(n).digest.hex(),'paths':paths,'histories':histories})
            expected = next(x for x in counts if (x['low_radix'],x['low_levels'],x['kind'])==(radix,levels,kind))
            fixtures.append({'low_radix':radix,'low_levels':levels,'mode':kind,'roots':roots,'stream':expected})
            print(radix,levels,kind,len(roots),flush=True)
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(fixtures,separators=(',',':'))+'\n')


if __name__ == '__main__':
    main()
