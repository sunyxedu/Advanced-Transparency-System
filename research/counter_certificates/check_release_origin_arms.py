"""Compare both deployed native query backends and reject changes to the retained-state hybrid boundary."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import external_prefix_caps as caps
from check_dual_issuer_selective import rank_args,receiver
from check_release_source_controls import read,permitted
import dual_issuer_conventional as before
import dual_issuer_selective as selected
import dual_issuer_views as dual
import held_dual_suffix as models
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import scaled_go_rank_control as rank


def run(case,c,n):
    area=models.DIR/(case+str(c)+'-'+str(n));s=models.bare(case,n);req=caps.decode((area/'req').read_bytes())
    base=json.loads((area/'complete-controls.json').read_text());gold=base['answer']
    _,_,tree,_=dual.build_job(s);group,_=selected.produce(s,req,tree);views,qs=rank_args(req)
    archive=SimpleNamespace(native=[s.ordinary.native[j] for j in sorted(selected.public_rows(req))],versions=s.ordinary.versions)
    point,_=rank.emit(archive,views,s.tree,s.raw,qs,'rank-final')
    options={}
    for mode,payload in (('groups',group[1:]),('rank',point)):
        # A separately preheld *later* native catalogue can authorize the ordinary reader directly.
        warm,_=best_transport([group[0],payload]);options['already-held-later-DY-'+mode]=len(warm)
        for family in (('DY',) if n==189 else ('DY','BH','BN')):
            source=permitted(case,n) if family=='DY' else before.existing_files(family,case,n)[1]
            proof=group[0] if family=='DY' else before.compact_pair(s,req)
            wire,codec=best_transport([b'DYread01',family,mode,source.read_bytes(),s.signature,proof,payload])
            result=receiver(case,n,req,wire);require(sha256(caps.encode(result)).hexdigest()==gold,'alternative direct proof disagrees')
            options[family+'-'+mode]=len(wire)
    held=(area/'initial/held').read_bytes();initial=transport((area/'digest-only-canonical.bundle').read_bytes());failures=[]
    def reject(label,action):
        try:action()
        except (ValueError,KeyError,RuntimeError,subprocess.CalledProcessError):failures.append(label);return
        raise AssertionError('accepted '+label)
    original=(area/'digest-only-canonical.bundle').read_bytes()
    reject('unapproved-earlier-root',lambda:read(case,req,original,held=bytes(32)))
    modified=list(initial);suffix=list(modified[3]);modified[3]=suffix
    opening=suffix[2]
    if isinstance(opening,list):
        words=[list(v) for v in opening[2]];j,v=words[0];words[0]=[j,v[:-1]+bytes([v[-1]^1])];suffix[2]=[*opening[:2],words]
    else:suffix[2]=opening[:-1]+bytes([opening[-1]^1])
    modified_wire=best_transport(modified)[0];reject('wrong-language-preimage',lambda:read(case,req,modified_wire,held=held))
    changed=[list(q) for q in req]
    for q in changed:
        if q[0]==len(s.views['ordinary'])-1:q[5]=bytes(32)
    reject('different-later-BG2',lambda:read(case,changed,original,held=held))
    suffix=list(initial[3]);rows=list(suffix[6]);rows[-1]=rows[-1]+b'x';suffix[6]=rows
    raw=best_transport([*initial[:3],suffix,*initial[4:]])[0]
    reject('modified-signed-raw-tail',lambda:read(case,req,raw,held=held))
    bad=list(transport((area/'digest-only-registered.bundle').read_bytes()));bad[2]=permitted('sabre',464).read_bytes() if case=='go' else permitted('go',189).read_bytes()
    raw=best_transport(bad)[0];reject('foreign-later-issued-state',lambda:read(case,req,raw,held=held))
    (area/'strong-registered.json').write_text(json.dumps(dict(arms=options,rejected=failures),indent=2)+'\n');print(case,options,failures)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.c,a.n)
