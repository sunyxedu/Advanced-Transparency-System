"""Check complete cold and retained actual source choices on the same original windows and native endpoints."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import binary_historical_control as bi
from check_dual_issuer_selective import receiver as direct_read
from check_held_dual_suffix import window_fields
from check_original_anchor_stock_batch import raw_replay
from dual_issuer_selective import produce,public_rows
import dual_issuer_views as dual
import external_prefix_caps as caps
import held_dual_suffix as hold
from monotone_graph import Reader
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import registered_rows as bg
from shared_window_genesis import record_tape


def permitted(case,n):
    return (Path('tmp/cross-key-margin-2026-11-23/go189/dual/receipt') if (case,n)==('go',189) else dual.AREA/(case+str(n))/'receipt')


def read(case,req,packet,*,held=None,resident=None):
    tag,acquisition,later,suffix,style,window=transport(packet);require(tag==b'RLeconom' and style in ('split','later-native'),'unknown original release envelope')
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        if acquisition is not None:
            require(held is None and resident is None,'an honest cold acquisition accepts no earlier state')
            held,state,memory=hold.admit_fields(case,acquisition,work/'initial');resident=(state,memory)
        require(type(held) is bytes and len(held)==32,'an actually checked earlier boundary is required')
        evidence={};x,y,_=hold.replay_fields(case,held,suffix,resident=resident,observe=evidence)
        seed=suffix[1] if suffix[1] is not None else resident[0];r=Reader(seed[5]);bx=bi.Endpoint.parse(r);r.done()
        r=Reader(seed[6]);by=bg.State.parse(r);r.done();trust,program,wasm,notes=hold.lang.locations(case);signed=suffix[3]
        if later is not None:
            path=work/'later.receipt';path.write_bytes(later)
            cert=dual.authorise(trust,hold.images(),hold.SDK,path,signed,notes)
            require((cert.epochs,cert.n,cert.raw,cert.original_histories)==(x.index,x.state.size,x.state.raw,dual.pair_root(x.history,y.history)),
                    'later genuinely registered histories differ from the original programs')
        # The original query receiver checks all old native gates, terminal and interim claimed roots.
        return window_fields(trust,req,window,(bx,by),(x,y),seed[8],observed=evidence if style=='split' else None)


def check(case,c,n):
    home=hold.DIR/(case+str(c)+'-'+str(n));old=hold.bare(case,c);src=hold.bare(case,n)
    aq=transport((home/'initial/enrollment').read_bytes());held=(home/'initial/held').read_bytes()
    state=caps.decode((home/'initial/start.cbor').read_bytes());memory=(home/'initial/linear.memory').read_bytes()
    req=caps.decode((home/'req').read_bytes());truth=[]
    for e,k,size,r,bi,bg,pin,h,lo,hi,last in req:
        a=tuple((p,src.raw[p]) for p in range(lo,hi) if k in src.labels[p]);truth.append(a[-1:] if last else a)
    truth=tuple(truth);digest=sha256(caps.encode(truth)).hexdigest();proof=permitted(case,n).read_bytes()
    _,claim,tree,_=dual.build_job(src);sparse,_=produce(src,req,tree)
    fields=[b'DYread01','DY','groups',proof,src.signature,sparse[0],sparse[1:]]
    direct,codec=best_transport(fields);require(direct_read(case,n,req,direct)==truth,'wrong genuine direct terminal source')
    raw=None
    for layout in range(3):
        trial,kind=best_transport([b'OAreplay',src.signature,layout,record_tape(src.raw,layout)])
        if raw is None or len(trial)<len(raw):raw,raw_codec=trial,kind
    require(tuple(raw_replay(case,req,raw))==truth,'incorrect complete raw genesis')
    # Strict all-publication raw control also consumes the actual registered dual source, even though the old tuples locally agree.
    raw_obj=transport(raw);strict_raw,sr_codec=best_transport([b'RLstrictRaw',proof,sparse[0],raw_obj])
    tag,seal,vproof,original=transport(strict_raw);require(tag==b'RLstrictRaw','bad strict raw origin')
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'proof';path.write_bytes(seal);cert=dual.authorise(src.trust,src.images,src.host,path,original[1],src.notes)
        dual.verify_views(cert,public_rows(req).values(),vproof)
    raw_reencoded,_=best_transport(original);require(tuple(raw_replay(case,req,raw_reencoded))==truth,'unmatched registered raw outputs')
    out=dict(questions=len(req),answer=digest,direct_registered=len(direct),direct_codec=codec,genesis_canonical=len(raw),
        genesis_codec=raw_codec,genesis_registered=len(strict_raw),genesis_registered_codec=sr_codec)
    (home/'direct.cold').write_bytes(direct);(home/'genesis.cold').write_bytes(raw)
    replay={m:transport((home/(m+'.suffix')).read_bytes()) for m in ('resident','digest-only')};alternatives={}
    for role in ('resident','digest-only','completely-cold'):
        resident=(state,memory) if role=='resident' else None;acq=aq if role=='completely-cold' else None
        suffix=replay['resident'] if acq else replay[role]
        for strict in (False,True):
            winner=None
            for style,file in [('later-native','queries'),('split','split-queries')]:
                body=[b'RLeconom',acq,proof if strict else None,suffix,style,transport((home/file).read_bytes())]
                wire,enc=best_transport(body)
                if winner is None or len(wire)<len(winner[0]):winner=wire,enc,style
            wire,enc,style=winner;name=role+('-registered' if strict else '-canonical')
            (home/(name+'.bundle')).write_bytes(wire)
            actual=read(case,req,wire,held=None if acq else held,resident=resident)
            require(actual==truth,'different whole-package actual old/current answers')
            alternatives[name]=dict(bytes=len(wire),codec=enc,role=role,later_registration=strict,query_mode=style)
            print(case,name,len(wire),style,flush=True)
    out['packages']=alternatives
    (home/'complete-controls.json').write_text(json.dumps(out,indent=2)+'\n');print(case,'genesis/direct',len(raw),len(direct),flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case');a.add_argument('c',type=int);a.add_argument('n',type=int)
    q=a.parse_args();check(q.case,q.c,q.n)
