"""Verify genuine rank and single-anchor historic key responses in isolated public configurations."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_run_large_queries import distinct_routes
from check_shared_window_service import wanted
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from native_crossover_reader import carriage
from shared_window_service import pack_questions,release
import shared_window_codec as codec
import single_successor_source as source
import single_successor_service as service
from check_alphabetic_menu_large import sha_meter
from check_signed_projection import load


def isolated(case,kind,qfile,response):
    cfg=service.installed(case,kind)
    root=Path('tmp/horizon-projection-2026-11-21')
    public=[root/(case+'128')/'trust',root/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id'),
            source.ROOT/'approved/successor_source.id',source.BH/'approved/flat_sorted_source.id',cfg.host,cfg.notes]
    optimized=source.ROOT/'optimal-approved/successor_source.id'
    if optimized.is_file():public.append(optimized)
    with TemporaryDirectory() as temp:
        for f in public:
            target=Path(temp)/f;target.parent.mkdir(parents=True,exist_ok=True);target.symlink_to(f.resolve())
        cmd=[sys.executable,Path(__file__).with_name('single_successor_reader.py').resolve(),case,kind,qfile.resolve(),response.resolve()]
        return subprocess.run(cmd,cwd=temp,capture_output=True)


def run(case,n,mode):
    s,a,out,_,bhid,bh=source.stage(case,n,mode)
    cfg=(source.ROOT/('optimal-approved' if mode=='optimal' else 'approved')/'successor_source.id').read_text().strip()
    cert=out/'receipt'
    assert verified_journal(s.host,cfg,cert)==(out/'expected').read_bytes()
    result={}
    for kind in ('ordinary','grouped'):
        v=verified_journal(s.host,s.images[kind],s.receipts[kind])
        accepted=source.accept(kind,s.trust,cfg,bhid,s.images[kind],s.host,s.notes,cert,bh,v,s.signature,[],mode)
        result[kind]={}
        names=['sparse','popular','historical']
        if mode in ('global','optimal'):names+=['rank','rank-minimum-siblings']
        if mode=='global':names+=['rank-optimal-bridge']
        for name in names:
            folder=out/'queries'/kind/name;folder.mkdir(parents=True,exist_ok=True)
            if name.startswith('rank'):
                epoch=accepted.native.anchor.last.epoch
                size,raw,aux=release(kind,s.views[kind][epoch])
                lo,hi=max(0,len(a.rows)//2-1),min(len(a.rows),len(a.rows)//2+1)
                req=[b'SCrankQ1',epoch,size,raw,aux,lo,hi]
                q=[[epoch,size,raw,b'public-terminal-rank-input',0,0,False,aux]]
                optimal=mode=='optimal' or name=='rank-optimal-bridge'
                proof=a.rank_proof(lo,hi,s.raw,omit=0 if name=='rank' and not optimal else accepted.n,optimized=optimal)
                work=dict(point_siblings=len(proof[4])//32,seed_hashes=int(lo>0))
                if name=='rank-optimal-bridge':
                    from successor_rank_layout import Shape,shape_link
                    old,new,bridge=shape_link(a.global_chains[1:],Shape.make(accepted.n,False),Shape.make(accepted.n,True))
                    assert old==a.global_tree.root() and new==a.optimized[0]
                    proof=[b'SCbridge',bridge,proof]
                    work['complete_one_time_shape_bridge']=len(bridge)
                truth=caps.encode([[k.to_bytes(32,'big'),p,s.raw[p]] for k,p,_ in a.rows[lo:hi]])
            else:
                q=s.requests[kind] if name=='historical' else questions(s,kind,name=='popular')
                req=pack_questions(q)
                proof=service.build(s,a,kind,q,mode)
                with distinct_routes(),sha_meter() as sh: checked,work=service.read(accepted,q,proof)
                if name=='historical':
                    golden=load(s.graph,'answers')
                    assert [sha256(caps.encode(x)).digest() for x in checked]==golden
                    truth=caps.encode(checked)
                else:truth=caps.encode(wanted(s,q));assert caps.encode(checked)==truth
                work=dict(work,verify_sha_blocks=sh['blocks'])
            qfile=folder/'request';qfile.write_bytes(codec.encode(req)[0])
            old=compact_claim(kind,s.sources[kind],q)
            value=[b'QXsucc01',cert.read_bytes(),s.signature,[source.NAMES.index(mode),bh,old,proof]]
            z,b,opts=carriage(value)
            for format,w in [('sw',z),('br11',b)]:
                p=folder/(format+'.wire');p.write_bytes(w)
                call=isolated(case,kind,qfile,p)
                assert call.returncode==0,(mode,kind,name,call.stderr[-600:])
                assert call.stdout==truth
            if name=='sparse':
                changed=[list(v) for v in q]
                for v in changed:
                    if v[0]==1:v[-1]=bytes(32)
                bad=folder/'incorrect-old-request';bad.write_bytes(codec.encode(pack_questions(changed))[0])
                assert isolated(case,kind,bad,folder/'sw.wire').returncode!=0
            result[kind][name]=dict(questions=len(q),sw=len(z),brotli11=len(b),bytes=min(len(z),len(b)),work=work,
                    answer_sha256=sha256(truth).hexdigest(),response_sha256=sha256(min((z,b),key=len)).hexdigest())
            print(mode,case,n,kind,name,result[kind][name],flush=True)
    (out/'verified-sessions.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('size',type=int);p.add_argument('mode',choices=source.NAMES)
    a=p.parse_args();run(a.case,a.size,a.mode)
