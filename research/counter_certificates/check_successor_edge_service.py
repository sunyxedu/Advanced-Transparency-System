"""Exercise actual interior successor, future birth, nonterminal empty and licensed-terminal branches."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json

from alphabetic_source import compact_claim
from check_shared_window_service import wanted
from check_successor_service import isolated
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from native_crossover_reader import carriage
from shared_window_service import pack_questions,release
import shared_window_codec as codec
import single_successor_service as service
import single_successor_source as source


def run(case,n):
    s,a,where,_,image,bh=source.stage(case,n,'per-key')
    names={route(k):k for row in s.labels for k in row}
    hot=max(a.by_key,key=lambda k:len(a.by_key[k]));ps=a.by_key[hot]
    dates=[v.size for v in s.views['ordinary']]
    def issuance(size):return next(i for i,t in enumerate(dates) if t>=size)
    j=max(0,min(len(ps)-2,len(ps)//2))
    tests={'interior':(issuance(ps[j]+1),names[hot],ps[j],ps[j]+1,False),
           'terminal-latest':(len(dates)-1,names[hot],0,n,True),
           'absent':(len(dates)-1,b'new-unseen-successor-name',0,n,False),
           'empty-bounds':(len(dates)-1,names[hot],3,3,False)}
    old=next(e for e,x in enumerate(dates) if x and x<n)
    unborn=next(k for k,x in a.by_key.items() if x[0]>=dates[old])
    tests['future-first-at-old-issuance']=old,names[unborn],0,dates[old],False
    ended=next((k for k,x in a.by_key.items() if x[-1]+1<n))
    tests['present-but-window-after-last']=len(dates)-1,names[ended],a.by_key[ended][-1]+1,n,False
    gaps=[(k,lowest,hi) for k,values in a.by_key.items() for lowest,hi in zip(values,values[1:]) if lowest+1<hi]
    if gaps:
        k,p,hi=gaps[0];tests['interior-empty-gap']=issuance(hi),names[k],p+1,hi,False
    dst=where/'edges';dst.mkdir(parents=True,exist_ok=True)
    cert=where/'receipt';scimage=(source.ROOT/'approved/successor_source.id').read_text().strip()
    report={}
    for kind in ('ordinary','grouped'):
        original=verified_journal(s.host,s.images[kind],s.receipts[kind])
        context=source.accept(kind,s.trust,scimage,image,s.images[kind],s.host,s.notes,cert,bh,original,s.signature,[],'per-key')
        out={}
        for label,(e,k,lo,hi,last) in tests.items():
            size,h,aux=release(kind,s.views[kind][e])
            q=[[e,size,h,k,lo,hi,last,aux]]
            packet=service.build(s,a,kind,q,'per-key')
            answers,work=service.read(context,q,packet)
            truth=caps.encode(wanted(s,q));assert caps.encode(answers)==truth
            if label in ('interior','future-first-at-old-issuance','interior-empty-gap'):assert work['successor_points']==1 and work['terminal_points']==0
            if label in ('absent','terminal-latest','present-but-window-after-last'):assert work['terminal_points']==1 and work['successor_points']==0
            if label=='empty-bounds':assert not work['terminal_points'] and not work['successor_points']
            old=compact_claim(kind,s.sources[kind],q)
            msg=[b'QXsucc01',cert.read_bytes(),s.signature,[1,bh,old,packet]]
            z,b,_=carriage(msg);wire=min((z,b),key=len)
            ask=dst/(kind+'-'+label+'.q');ask.write_bytes(codec.encode(pack_questions(q))[0])
            path=dst/(kind+'-'+label+'.wire');path.write_bytes(wire)
            call=isolated(case,kind,ask,path);assert call.returncode==0 and call.stdout==truth
            if label=='interior':
                fake=deepcopy(msg);part=fake[-1][-1][3][1][0][1][1]
                # The anchor claims to be a true successor. Shift it inside the accepted result.
                assert part[2]==0
                part[4]=lo
                bad=dst/(kind+'-invalid-successor.wire');bad.write_bytes(carriage(fake)[0])
                assert isolated(case,kind,ask,bad).returncode!=0
            out[label]=dict(raw_interval=[lo,hi],ordinal_cover=e,answer_count=len(answers[0]),hidden_hashes=work['point_siblings'],
                            immutable_points=work['successor_points'],terminal_points=work['terminal_points'],
                            bytes=len(wire),sha256=sha256(wire).hexdigest())
        report[kind]=out
    (dst/'checked.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,n,report['ordinary'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    opt=p.parse_args();run(opt.case,opt.n)
