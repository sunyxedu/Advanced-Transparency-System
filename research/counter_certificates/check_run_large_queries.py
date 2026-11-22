"""Compare coordinate, flat and original BI historical proofs on the signed 49k trace with explicit root authority."""

from contextlib import contextmanager
from functools import lru_cache
from hashlib import sha256
import sys
import json
from pathlib import Path
from types import MethodType

from check_alphabetic_menu_large import sha_meter
from check_shared_window_service import Original128
from check_run_source_proof import ROOT
import external_prefix_caps as caps
from ct_balance_log import route
import flat_sorted_source as flat
import group_native_bi as pergroup
import shared_issuance_cover as catalogue
from measure_run_source_controls import large_source
import rank_batch_service as conventional
import run_position_source as runs
from shared_window_service import read_questions
import shared_window_codec as transport
from snapshot_hash_archive import Archive
import snapshot_window_service as ordinal


@contextmanager
def distinct_routes():
    # All candidates may route the same original name just once within a proof.
    taken=[m for m in tuple(sys.modules.values()) if getattr(m,'route',None) is route
           and getattr(m,'__file__',None) and Path(m.__file__).resolve().parent==Path(__file__).resolve().parent]
    raw=route
    cache=lru_cache(maxsize=None)(raw)
    try:
        for module in taken:module.route=cache
        yield
    finally:
        for module in taken:module.route=raw


def strong_original(s,name,qs,when):
    saved=Path('tmp/native-BI-groups-2026-11-22/go49152')/name/(when+'-mixed')
    if not saved.is_file() and when=='latest':
        saved=saved.with_name('nearest-mixed')
        p=transport.decode(saved.read_bytes())
        assert p[1]==len(s.views['ordinary'])-1
    else:
        p=transport.decode(saved.read_bytes())
    by_size={v.size:i for i,v in enumerate(s.views['ordinary'])}
    mandatory={p[1],*(r[0] for r in qs)}
    extra=sorted({by_size[r[1]] for r in qs if r[1] in by_size}-mandatory)
    ids=sorted(mandatory|set(extra))
    proof=s.catalogues['ordinary'].prove(ids)
    def check(w):
        tag,extras,opening,body=w
        assert tag==b'RGgroup1'
        used=sorted({body[1],*(r[0] for r in qs),*extras})
        vs=catalogue.verify(s.sources['ordinary'],used,opening)
        assert all(vs[i].size in {q[1] for q in qs} for i in extras)
        return pergroup.read(vs,qs,body,calendar=None)[0]
    return [b'RGgroup1',extra,proof,p],check


def go():
    s=large_source()
    s.postings=MethodType(Original128.postings,s)
    cd=ROOT/'go49152'/'control'
    prior=(cd/'ordinary.journal').read_bytes()
    rc=runs.Material(s)
    bh=Archive()
    flatlib=flat.Material(s,bh)
    stages=[('coordinate',rc.job,cd/'RC.journal'),('flat',flatlib.job,cd/'BH.journal')]
    for name,job,file in stages:
        check=job([(bytes.fromhex(s.images['ordinary']),prior)])[1]
        assert check==file.read_bytes()
    rca=runs.bind(s.trust,'ordinary',s.images['ordinary'],prior,(cd/'RC.journal').read_bytes(),s.signature,s.notes,[])
    bha=flat.bind('ordinary',s.trust,s.images['ordinary'],prior,(cd/'BH.journal').read_bytes(),s.signature,s.notes)
    small=Path('tmp/go-scaled-direct-2026-11-22')
    out=ROOT/'go49152/warm'
    out.mkdir(parents=True,exist_ok=True)
    info={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        q=read_questions(transport.decode((small/name/'request').read_bytes()))
        gold=caps.decode((small/name/'golden').read_bytes())
        prices={}
        for label in ('coordinate','flat','original','original-group'):
            for mode in (('latest',) if label=='original' else ('nearest','latest') if label=='original-group' else ('window','latest')):
                if label=='coordinate':
                    packet=runs.build(s,rc,'ordinary',q,mode)
                    check=lambda p:runs.read('ordinary',rca,q,p)[0]
                elif label=='flat':
                    packet,_=ordinal.build(s,flatlib,bh,'ordinary',q,mode=mode)
                    check=lambda p:ordinal.read(bha,q,p)
                elif label=='original-group':
                    packet,check=strong_original(s,name,q,mode)
                else:
                    body,_=conventional.build(s,q)
                    packet=caps.decode(body)
                    check=lambda p:conventional.read(s.sources['ordinary'],q,caps.encode(p))[0]
                wire,_=transport.encode(packet)
                (out/f'{name}-{label}-{mode}.wire').write_bytes(wire)
                with distinct_routes(),sha_meter() as meter:
                    answer=check(transport.decode(wire))
                assert [sha256(caps.encode(a)).digest() for a in answer]==gold
                prices[label+'-'+mode]=dict(warm_bytes=len(wire),verification_sha_blocks=meter['blocks'],
                                            wire_sha256=sha256(wire).hexdigest(),questions=len(q))
        info[name]=prices
        print(name,{k:(v['warm_bytes'],v['verification_sha_blocks']) for k,v in prices.items()},flush=True)
    result=dict(authority='These 270-release roots are semantic projections of the actual signed raw policy. Independently held issuer sizes are 0,16,20,128. No 49,152-record stock source receipt is included.',
                signed=s.sources['ordinary'][2],positions=rc.cuts[-1].count,all_cases=info)
    (out/'checked.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    go()
