"""Reject malformed private indexes and confirm corrupted physical material fails a genuine old proof."""

from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from bench_native_block_price import OUT
from check_backward_radix_frame import refuses
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode
from raw_priced_runs import Store
from rfc_catalog_query import inclusion_path,verify_inclusion


def run(case):
    folder=OUT/case/'causal-competition'
    dates,pins,_=decode((folder/'origin').read_bytes())
    f=folder/'smaller-runs.cache';count=0
    with TemporaryDirectory(dir=folder) as name:
        d=Path(name);dest=d/'test'
        for raw in ('raw.frames','raw.offsets'):(d/raw).hardlink_to(folder/raw)
        copyfile(f,dest)
        for mapped in (False,True):
            db=Store(d,dest,dates,pins,mapped=mapped)
            try:
                # Choose an actually present word at a nonzero range starting below a genuine old root.
                for z,(starts,ends,offsets) in enumerate(db.levels):
                    for a,b,j in zip(starts,ends,offsets,strict=True):
                        g=max(1,a)
                        if g<b and ((g^1)+1)<<z<=dates[-1]:
                            pos=(g^1)<<z
                            off=db.begin+32*(j+g-a)
                            break
                    else:continue
                    break
                else:raise AssertionError("no usable historical sibling")
                e=next(i for i,n in enumerate(dates) if n>=((g//2+1)<<(z+1)))
                row=db.raw.row(pos);gold=inclusion_path(db.cut(e),pos)
                verify_inclusion(dates[e],pos,TreeHash.leaf(row),pins[e],gold)
            finally:db.close()
            with dest.open('r+b') as out:
                out.seek(off);old=out.read(1);out.seek(off);out.write(bytes((old[0]^1,)))
            bad=Store(d,dest,dates,pins,mapped=mapped)
            try:
                proof=inclusion_path(bad.cut(e),pos)
                assert gold!=proof
                refuses(verify_inclusion,dates[e],pos,TreeHash.leaf(row),pins[e],proof);count+=1
            finally:bad.close()
            with dest.open('r+b') as out:out.seek(off);out.write(old)
        false=list(pins);false[-1]=bytes(32);refuses(Store,d,dest,dates,false);count+=1
        with dest.open('ab') as out:out.write(b'x')
        refuses(Store,d,dest,dates,pins);count+=1
    print(case,count,"altered/sealed-root or private file checks rejected")


if __name__=='__main__':
    import sys
    run(sys.argv[1])
