"""Reject inconsistent old root, cut values, known bytes and compilation under a genuine source handoff."""

from copy import deepcopy
from pathlib import Path
import json

from blind_native_receipt import read
from build_raw_gap_guest import HOST
from check_blind_native_receipt import ROOT
from check_byte_row_projection import guards
from check_shared_window_genesis import config
import external_prefix_caps as caps
from multihead_repair_receiver import transport
import shared_window_codec as codec
from shared_window_service import read_questions


def test(case,role,two):
    area=ROOT/(f'{case}-{role}'+('-two' if two else ''))/'few'
    packet=transport((area/'packet').read_bytes());q=read_questions(codec.decode((area/'req').read_bytes()))
    calendar=caps.decode((area/'calendar').read_bytes())
    _,trust,_,_,_,go=config(case)
    kernel,pred=guards(case,True);api=None if pred is None else pred[:2]
    approved=(ROOT/('two-way.id' if two else 'approved.id')).read_text().strip()
    def run(v,qs):
        return read(trust,role,calendar,qs,v,approved,HOST,kernel,go,predicate=api)
    good,_=run(packet,q)
    assert len(good)==len(q)
    errors={}
    def bad(label,v,qs=q):
        try:run(v,qs)
        except ValueError as e:errors[label]=str(e)
        else:raise AssertionError(f'accepted {label}')
    p=deepcopy(packet);p[2]=[0,64,9]+([0] if two else []);bad('mismatched original plan',p)
    p=deepcopy(packet);p[6]=bytes([p[6][0]^1])+p[6][1:];bad('changed observable source bytes',p)
    if packet[-1]:
        p=deepcopy(packet);p[-1]=bytes([p[-1][0]^1])+p[-1][1:];bad('changed transferred field',p)
    altered=deepcopy(q)
    for r in altered:
        if r[0]==len(calendar):r[7]=bytes(32)
    bad('different old auxiliary pin',packet,altered)
    if packet[8]:
        p=deepcopy(packet);p[8]=bytes([p[8][0]^1])+p[8][1:];bad('changed original body proof',p)
    return errors


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('role');p.add_argument('--two-way',action='store_true')
    a=p.parse_args();result=test(a.case,a.role,a.two_way)
    out=ROOT/(f'{a.case}-{a.role}'+('-two' if a.two_way else ''))
    (out/'negative.json').write_text(json.dumps(result,indent=2)+'\n')
    print(a.case,a.role,result)
