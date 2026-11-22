"""Resolve the directory or catalogue pinned by each native timing fixture, outside the verifier kernel timing."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import alphabetic_layout_menu as catalogue
import alphabetic_source as service
from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_signed_projection import load
from checkpoint_service import State
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from packed_digit_runs import require
import scaled_go_direct_source as scaled
import weighted_group_dictionary as weighted


def matches(fixtures,balanced,unit,count,root):
    for f in fixtures:
        v=f['layouts'];chosen=v['optimal-tariff'];c=chosen['catalogue']
        if (v['balanced']['root']!=balanced.hex() or v['unit']['root']!=unit.hex() or c['count']!=count
                or c['root']!=root.hex()): return False
        path=[c['index'],[bytes.fromhex(x) for x in c['siblings']]]
        catalogue.check(root,count,path,bytes.fromhex(chosen['root']))
    return True


def certified(case,fixtures,exp):
    store,trust,_,_,_,go=config(case)
    host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    image=(store.parent/'final-binary_issuances.id').read_text().strip()
    prior=verified_journal(host,image,store/'final-control/ordinary.receipt')
    signed=load(store,'signed-head')
    for scope in ('menu','compact'):
        base=exp/scope
        proof=base/case/'receipt'; program=(base/'alphabetic_source.id').read_text().strip()
        claim=verified_journal(host,program,proof)
        source=service.join_claims('ordinary',trust,image,prior,claim,signed,go)
        require(source.count==fixtures[0]['directory_count'] and source.size==128,'different original certified endpoint')
        if matches(fixtures,source.directory,source.weighted,source.menus,source.menu_root):
            return dict(mode='genuine verified original source receipt',size=source.size,signed_raw_size=source.native[2],
                        image=program,receipt=proof.stat().st_size,receipt_digest=sha256(proof.read_bytes()).hexdigest(),
                        old_BI_receipt_checked_separately=True,catalogue=source.menu_root.hex(),entries=source.menus,
                        matched_profiles=scope)
    raise ValueError('no genuine source certificate binds the measured 128-record roots')


def replayed(fixtures):
    trust,wasm,reader,go,rows,tree,attachment=scaled.original()
    checked=[]
    with policy(reader,wasm,trust.policy) as project:
        for j in range(0,len(rows),256): checked.extend(project(rows[j:j+256]))
    source=Path('tmp/go-scaled-direct-2026-11-22')
    require(caps.encode(checked)==(source/'native-labels.cbor').read_bytes(), 'different signed full-source policy labels')
    views=[State.decode(v) for v in caps.decode((source/'views.cbor').read_bytes())]
    require([v.size for v in views]==[0,*scaled.CALENDAR] and all(tree.at(v.size).root==v.raw for v in views),
            'different declared native publication calendar')
    obj=SimpleNamespace(trust=trust,views={'ordinary':views},raw=rows,labels=checked)
    for compact in (False,True):
        pub=service.Publisher(obj,minimize_menu=compact)
        cat=pub.menu
        if matches(fixtures,pub.directory.root(),weighted.root(pub.weighted),len(cat.ids),cat.tree.root()):
            return dict(mode='deterministic approved WASM replay on the signed raw Go prefix',size=len(rows),signed_raw_size=71661705,
                        raw_root=tree.root().hex(),published_earlier_original_BI=[0,16,20,128],derived_later_roots=267,
                        policy=trust.policy.hex(),catalogue=cat.tree.root().hex(),entries=len(cat.ids),
                        compact=compact,source_receipt_priced=False)
    raise ValueError('independent full source failed to bind the measured experimental roots')


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('fixtures',type=Path);cli.add_argument('work',type=Path);args=cli.parse_args()
    data={}
    for case in ('sabre','go','large'):
        fs=[json.loads((args.fixtures/(label+'.json')).read_bytes()) for label in (case,case+'-existing')]
        data[case]=replayed(fs) if case=='large' else certified(case,fs,args.fixtures.parent)
    (args.work/'source-authority.json').write_text(json.dumps(data,indent=2)+'\n');print(data)
