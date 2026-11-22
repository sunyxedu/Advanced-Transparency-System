"""Compare chronological lifetime witnesses and unchanged original alternatives on the signed Go calendar."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace,MethodType

from age_biased_catalogue import AgeCatalogue,geometry
from check_alphabetic_menu_large import sha_meter
from check_flat_sorted_source import env as native_env
from check_run_large_queries import distinct_routes
from check_shared_window_service import Original128
import external_prefix_caps as caps
import flat_sorted_source as flat
from measure_run_source_controls import large_source,COST
from shared_window_service import read_questions
import shared_window_codec as codec
from snapshot_hash_archive import Archive
from validity_history import History,Gap
import validity_source as protocol


def run(out):
    s=large_source();s.postings=MethodType(Original128.postings,s)
    old=Archive();m=flat.Material(s,old)
    source=Path('tmp/run-source-control-2026-11-22/go49152/control')
    claim=(source/'ordinary.journal').read_bytes()
    assert s.ordinary.job()[1]==claim
    image=s.images['ordinary']
    prices={};fees={}
    rows=[(k,pos,old.raw_hashes[pos]) for k,pos in sorted(old.terms)]
    for label,uniform in [('biased',False),('uniform',True)]:
        table=History(rows,uniform=uniform)
        wire,expected=protocol.compile_input(1,s,m,old,table,[(bytes.fromhex(image),claim)])
        directory=out/'matched-large';directory.mkdir(parents=True,exist_ok=True)
        src=directory/(label+'.input');dst=directory/(label+'.journal');log=directory/(label+'.log')
        src.write_bytes(wire)
        with log.open('w') as f:
            subprocess.run([COST,out/'approved/age_validity_source.bin',src,dst,image,source/'ordinary.journal'],
                           env=native_env(Path('tmp'),8),stdout=f,stderr=f,check=True)
        assert dst.read_bytes()==expected
        mtr=re.search(r'user_cycles=(\d+) segments=(\d+)',log.read_text());assert mtr
        fees[label]=dict(user_cycles=int(mtr[1]),segments=int(mtr[2]),bytes=len(wire),root=table.root.hex())
        state=protocol.Approved(m.cuts[-1],s.sources['ordinary'],len(table.objects),uniform,table.root)
        files=Path('tmp/go-scaled-direct-2026-11-22')
        for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
            q=read_questions(codec.decode((files/name/'request').read_bytes()))
            golden=caps.decode((files/name/'golden').read_bytes())
            for compact in (False,True):
                packet=protocol.build(s,m,table,'ordinary',q,compact=compact)
                sent,_=codec.encode(packet)
                with distinct_routes(),sha_meter() as counter:
                    answers=protocol.read('ordinary',state,q,codec.decode(sent))
                assert [sha256(caps.encode(ans)).digest() for ans in answers]==golden
                prices.setdefault(name,{})[label+('-shared' if compact else '-basic')]=dict(
                    warm_bytes=len(sent),queries=len(q),returned=sum(map(len,answers)),sha_blocks=counter['blocks'],
                    anchors=len(packet[-1][1 if compact else 2]),hidden_hashes=len(packet[-1][3])//32,
                    digest=sha256(sent).hexdigest())
    # In this native mutable control the certificate dictionary always holds the current values only.
    live=AgeCatalogue([Gap(None,None,0,0).digest()])
    clock=0;work=[];at=0
    for end in [c.size for c in m.cuts[1:]]:
        patches={};added=[];base=live.head.count
        while at<len(table.edits) and table.edits[at][0]<end:
            pos,closed,new=table.edits[at]
            for i,value in closed:
                if i<base:patches[i]=value
                else:added[i-base]=value
            added.extend(new);at+=1
        live.publish(end,added,rewrite=patches.items())
        work.append(dict(end=end,objects=len(added),old_rewrites=len(patches),**{k:v for k,v in live.last_work.items() if k not in ('objects','old_rewrites')}))
    dated=History(rows)
    assert live.root.value==dated.root
    result=dict(raw=len(s.raw),postings=len(rows),objects=len(table.objects),distinct=len(table.keys),
         signed=s.sources['ordinary'][2],certified_old_raw_sizes=[0,16,20,128],large_terminal_is_conditional=True,
         native=fees,prices=prices,update_work=work,
         exact_ordinal_excess=geometry(len(dated.objects)).excess)
    (out/'matched-large'/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(source=fees,prices={k:{n:p['warm_bytes']for n,p in v.items()}for k,v in prices.items()})))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=Path('tmp/age-validity-2026-11-22'))
    run(p.parse_args().out)
