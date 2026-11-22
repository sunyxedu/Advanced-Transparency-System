"""Check incremental run-source certificates from genuine native issuances and a prior sealed coordinate root."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_alphabetic_menu_large import sha_meter
from check_extended_source_queries import questions
from check_run_source_proof import inputs,APPROVED
from check_shared_window_service import wanted
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
import online_slot_dictionary as native
from packed_digit_runs import require
import run_position_source as rc
import run_position_step as step
import shared_window_codec as codec


def extend(trust,kind,source_image,native_image,host,notes,requests,packet):
    name,old_cert,new_cert,signed,old_open,steps,body=packet
    require(name==b'RCextend','wrong incremental coordinate service')
    with TemporaryDirectory() as d:
        receipt=Path(d)/'original'
        receipt.write_bytes(new_cert)
        original=native.Source.cold(kind,trust,native_image,host,receipt,signed,notes)
        if old_cert:
            receipt.write_bytes(old_cert)
            journal=verified_journal(host,source_image,receipt)
            require(journal[:8]==b'RCclaim1','unapproved prior run source')
            old=flat.Anchor.parse(b'BHclaim1'+journal[8:])
            require(old.policy==trust.policy,'wrong coordinate prefix policy')
            pins,_,_=original.pins([old.last.epoch],old_open)
            p=pins[old.last.epoch]
            require(p.underlying()==(old.last.epoch,old.last.size,old.last.raw,old.last.chain),
                    'unjoined earlier coordinate source and new native issuer')
            first=step.Root(old.last,old.catalogue)
        else:
            require(old_open==b'','unexpected startup evidence')
            first=step.GENESIS
    current=first
    for v in steps:current=step.advance(original,current,v)
    require(current.cut.epoch==original.epochs,'missing new source releases')
    a=flat.Anchor(trust.policy,current.cut,current.catalogue,())
    return rc.read(kind,flat.Approved(a,kind,original.verified),requests,body)[0]


def run(case,n,prior_size):
    s,mat,area=inputs(case,n)
    image=(APPROVED/'run_position_source.id').read_text().strip()
    base=next(i for i,c in enumerate(mat.cuts) if c.size==prior_size)
    oldcert=(area.parent/(case+str(prior_size))/'receipt').read_bytes() if base else b''
    result={}
    for kind in ('ordinary','grouped'):
        original=native.Source(kind,s.sources[kind])
        plan=step.transcript(s,original,mat)
        head=step.GENESIS
        for i,(p,_) in enumerate(plan,1):
            head=step.advance(original,head,p)
            assert head==step.Root(mat.cuts[i],mat.catalogue.at(i).root)
        old_open=original.view_proof(base,s.catalogues[kind]) if base else b''
        costs={}
        for many in (False,True):
            key='popular' if many else 'sparse'
            qs=questions(s,kind,many)
            body=rc.build(s,mat,kind,qs)
            packet=[b'RCextend',oldcert,s.receipts[kind].read_bytes(),s.signature,old_open,[p for p,_ in plan[base:]],body]
            # The canonical CT STH is a map; encode the original signed link as one common field for transport.
            packed=[*packet];packed[3]=caps.encode(packed[3])
            wire=codec.encode(packed)[0]
            recovered=codec.decode(wire);recovered[3]=caps.decode(recovered[3])
            truth=caps.encode(wanted(s,qs))
            assert caps.encode(extend(s.trust,kind,image,s.images[kind],s.host,s.notes,qs,recovered))==truth
            charges=[]
            start=step.Root(mat.cuts[base],mat.catalogue.at(base).root)
            for p,w in plan[base:]:
                with sha_meter() as met: start=step.advance(original,start,p)
                charges.append(dict(**w,full_step_bytes=len(p),root_verifier_blocks=met['blocks']))
            if not many:
                # Reused old frontier and a still-valid first/terminal source receipt cannot authorize a missing step.
                bad=[*recovered];bad[5]=bad[5][:-1]
                try:extend(s.trust,kind,image,s.images[kind],s.host,s.notes,qs,bad)
                except ValueError:pass
                else:raise AssertionError('dropped new issuance accepted')
                for j in (2,3,4,5,6,7):
                    for i,source_step in enumerate(recovered[5]):
                        old=step.Root(mat.cuts[base+i],mat.catalogue.at(base+i).root)
                        point=caps.decode(source_step)
                        if j==2:point[j]=[b'wrong original anchor',b'']
                        elif not point[j]:continue
                        else:point[j]=point[j][:-1]+bytes([point[j][-1]^1])
                        try:step.advance(original,old,caps.encode(point))
                        except (ValueError,IndexError):pass
                        else:raise AssertionError('changed coordinate transition accepted')
                        break
            costs[key]=dict(source_steps=charges,full_cold_bytes=len(wire),
                           transfer_digests=sha256(wire).hexdigest(),answer_sha256=sha256(truth).hexdigest(),
                           held_earlier_size=prior_size,checked_raw_occurrences=sum(len(z) for z in wanted(s,qs)))
        result[kind]=costs
    (area/f'increment-from-{prior_size}.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:{s:v['full_cold_bytes'] for s,v in vals.items()} for k,vals in result.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('--previous-size',type=int,default=0)
    a=p.parse_args();run(a.case,a.n,a.previous_size)
