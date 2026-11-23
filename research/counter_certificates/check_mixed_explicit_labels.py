"""Compare native issuers when the receiver already has the stock proof verifier and executes no local mapper."""

from hashlib import sha256
import json

from check_lifetime_fused_source import current
from check_mixed_ranked_frames import AREA,mixed_questions
from check_shared_window_service import wanted
import external_prefix_caps as caps
import licensed_projection_receiver as prior
import licensed_record_projection as licensed
import mixed_issuer_open as issued
from mixed_ranked_frames import Publisher
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require


def check(case,n,cohort):
    root=AREA/(case+str(n))/cohort
    prev=json.loads((root/'verified.json').read_bytes())
    earlier=json.loads((root/'partial.json').read_bytes())
    market=json.loads((root/'matched-issuers.json').read_bytes())
    s,_,signed=current(case,n)
    E=len(prev['calendar'])
    qs=mixed_questions(s,{E} if cohort=='late' else {j for j in range(1,E+1) if j%2==0})
    expected=tuple(wanted(s,qs))
    require(sha256(caps.encode(expected)).hexdigest()==market['gold'],'different original response set')
    pub=Publisher(s,qs)
    results={}
    for role in ('ordinary','grouped'):
        q=qs if role=='ordinary' else [[*x[:-1],s.views[role][x[0]].root] for x in qs]
        cert=s.receipts[role].read_bytes()
        sizes={}
        for family,names in [('mixed',earlier['candidates']),
                             ('previous',[label for label in prev['candidates'] if label.startswith('previous-global/')])]:
            best=None
            for name in names:
                fields=transport((root/(name.replace('/','-')+'.cold')).read_bytes())
                if family=='mixed':
                    body=fields[3]
                    chosen=licensed.read_positions(E,body[2])
                    body[5]=pub.explicit(chosen)
                    out=[b'MRissued',cert,signed,body]
                else:
                    body=fields[4]
                    chosen=licensed.read_positions(E,body[2])
                    body[9],body[10]=pub.explicit(chosen)
                    out=[b'LPbatch1',role,cert,fields[3],body]
                buf,codec=best_transport(out)
                sizes[family+'/'+name]=len(buf)
                if best is None or len(buf)<len(best[0]):
                    best=buf,codec,name
            buf,codec,name=best
            if family=='mixed':
                answers,_=issued.read(role,s.trust,s.images[role],s.host,s.notes,q,buf,None)
            else:
                answers=prior.read_decoded(case,role,q,transport(buf))
            require(tuple(answers)==expected,'explicit stock original source evidence changed the answer')
            (root/(role+'-explicit-'+family+'.cold')).write_bytes(buf)
        results[role]=dict(prices=sizes,existing_native=market['profiles'][role]['bytes']['native'])
        print(case,n,cohort,role,[(a,min(v for k,v in sizes.items() if k.startswith(a))) for a in ('mixed','previous')],flush=True)
    (root/'explicit-labels.json').write_text(json.dumps(dict(gold=market['gold'],profiles=results),indent=2)+'\n')


if __name__=='__main__':
    import sys
    check(sys.argv[1],int(sys.argv[2]),sys.argv[3])
