#!/usr/bin/env python3
"""Finite admission and prepared-update boundaries for index-only conversion."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import cached_selective_index as index
from check_cached_selective_index import semantic
import selective_index_rebuild as rebuild


def fails(call):
    try:
        call()
    except (AssertionError, ValueError, TypeError):
        return
    raise AssertionError('invalid finite parameter accepted')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    context=sha256(b'finite-selective-rebuild-admission').digest()
    p=index.Profile(context,2,1,1,8)
    writer,role=index.Writer(p),index.Auditor(p)
    counts=Counter()
    for row in range(230):
        packet=writer.append(0)
        assert role.advance(0,packet)
        counts['finite_own_updates']+=1
    target=rebuild.next_profile(p,3,1)
    new,claim=rebuild.build_writer(writer,target,Counter())
    own=semantic(role)
    tokens=tuple(rebuild.evidence(writer))
    for bad in (p,rebuild.next_profile(p,1,2),index.Profile(context,4,1,4,8),
                index.Profile(context,2,2,4,8),index.Profile(context,2,1,3,16)):
        assert rebuild.audit_rebuild(role,bad,claim,iter(tokens),Counter()) is None
        assert semantic(role)==own
        counts['incompatible_profile_rejections']+=1
    for call in (lambda: rebuild.next_profile(p,3,0),lambda: rebuild.next_profile(p,3,255),
                 lambda: rebuild.next_profile(p,8,1),lambda: rebuild.policy_cut(p,128,8),
                 lambda: rebuild.policy_cut(p,True),lambda: rebuild.policy_cut(p,1,False)):
        fails(call)
        counts['finite_parameter_rejections']+=1
    converted=rebuild.audit_rebuild(role,target,claim,iter(tokens),Counter())
    assert converted is not None and converted.pin==new.pin
    writer,role=new,converted
    packet=writer.append(0)
    plan=role.prepare(0,packet)
    assert plan is not None
    pending=semantic(role)
    next_p=rebuild.next_profile(target,4,2)
    assert rebuild.audit_rebuild(role,next_p,claim,(),Counter()) is None
    assert semantic(role)==pending and role.pending is plan
    role.abort(plan)
    assert role.advance(0,packet)
    counts['pending_update_rejections_preserve_plan']+=1
    counts['finite_own_updates']+=1
    while writer.rows<254:
        packet=writer.append(0)
        assert role.advance(0,packet)
        counts['finite_own_updates']+=1
    assert writer.rows==role.rows==254
    before=semantic(role)
    bad=index.Update(role.pin,replace(role.pin,rows=255),None)
    assert not role.advance(0,bad) and semantic(role)==before
    fails(lambda:writer.append(0))
    assert writer.poisoned and writer.pin==role.pin
    counts['exhaustion_fail_closed']+=1
    result={'passed':True,'kind':'finite relation boundaries, no timing/security claim',
            'counts':dict(counts),'counter_limit':p.counter_limit}
    text=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if args.output:args.output.write_text(text)
    print(text,end='')


if __name__=='__main__':main()
