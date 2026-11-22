"""Price current BI-scoped history catalogues against the same signed Go records and 270 release projections."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from check_alphabetic_menu_large import sha_meter
from check_flat_sorted_source import env as native_env
from check_run_large_queries import distinct_routes
import covering_history as cv
import external_prefix_caps as caps
import flat_sorted_source as flat
import historical_layout_source as dag
from measure_run_source_controls import large_source,COST
from monotone_graph import field
from phase_range_cache import Retrospective
import shared_window_codec as codec
from shared_window_service import read_questions
from snapshot_hash_archive import Archive


def main():
    root=Path('tmp/history-layout-2026-11-22')
    out=root/'conditional-large'
    out.mkdir(parents=True,exist_ok=True)
    s=large_source();old=Archive();m=flat.Material(s,old)
    prior_dir=Path('tmp/run-source-control-2026-11-22/go49152/control')
    original=(prior_dir/'ordinary.journal').read_bytes()
    image=s.images['ordinary']
    assert s.ordinary.job()[1]==original
    pairs=[(bytes.fromhex(image),original)]
    cvm=cv.Material([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)],len(s.raw))
    phase=Retrospective([q.size for q in m.cuts[1:]],m.records)
    v1,j1=cv.make(1,s,m,old,cvm,pairs)
    v2,j2,_=dag.make(2,s,m,old,phase,pairs)
    base=root/'large/49152/causal-all'
    before=(base/'input').read_bytes();target=(base/'expected').read_bytes()
    assert before[-1]==target[-1]==0 and target[:8]==b'CAcore01'
    v3=before[:-1]+b'\1'+bytes.fromhex(image)+field(original)
    j3=b'CAclaim1'+target[8:-1]+b'\1'+bytes.fromhex(image)+sha256(original).digest()
    fees={}
    for name,program,data,claim in [('static',root/'cover-approved/covering_history.bin',v1,j1),
                                   ('phase',root/'approved/historical_layout_source.bin',v2,j2),
                                   ('causal',root/'causal-approved/causal_cover.bin',v3,j3)]:
        src=out/(name+'.input');dst=out/(name+'.journal');log=out/(name+'.log')
        src.write_bytes(data)
        with log.open('w') as f:
            subprocess.run([COST,program,src,dst,image,prior_dir/'ordinary.journal'],stdout=f,stderr=f,
                           check=True,env=native_env(Path('tmp'),8))
        assert dst.read_bytes()==claim
        matched=re.search(r'user_cycles=(\d+) segments=(\d+)',log.read_text())
        assert matched
        fees[name]=dict(user_cycles=int(matched[1]),segments=int(matched[2]),input_bytes=len(data),journal=sha256(claim).hexdigest())
    qhome=Path('tmp/go-scaled-direct-2026-11-22')
    source=dag.Material(m,phase)
    import snapshot_window_service as common
    sets={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        req=read_questions(codec.decode((qhome/name/'request').read_bytes()))
        gold=caps.decode((qhome/name/'golden').read_bytes())
        res={}
        for choice in ('cut','early','shared'):
            value=cv.build(s,m,cvm,'ordinary',req,early=choice=='early',shared=choice=='shared')
            encoded,_=codec.encode(value)
            with distinct_routes(),sha_meter() as meter:
                ans=cv.read('ordinary',(m.cuts[-1],len(cvm.bands),cvm.catalogue.root(),s.sources['ordinary']),req,codec.decode(encoded))
            assert [sha256(caps.encode(x)).digest() for x in ans]==gold
            res[choice]=dict(warm_bytes=len(encoded),verify_sha_blocks=meter['blocks'],opened_covers=len(value[-1]))
        for point in ('window','raw','latest'):
            packet,_=common.build(s,source,phase,'ordinary',req,mode=point)
            encoded,_=codec.encode(packet)
            from types import SimpleNamespace
            verified=flat.Approved(SimpleNamespace(last=source.cuts[-1],catalogue=source.catalogue.root()),'ordinary',s.sources['ordinary'])
            with distinct_routes(),sha_meter() as meter:
                ans=common.read(verified,req,codec.decode(encoded))
            assert [sha256(caps.encode(x)).digest() for x in ans]==gold
            res['all-roots-'+point]=dict(warm_bytes=len(encoded),verify_sha_blocks=meter['blocks'])
        sets[name]=res
    report=dict(signed=s.sources['ordinary'][2],raw_size=len(s.raw),actual_prior_roots=[0,16,20,128],
        authority='Conditional guest execution with the exact original BI terminal projection only; no full 49,152-record source receipt.',
        fees=fees,workloads=sets)
    (out/'matched.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':
    main()
