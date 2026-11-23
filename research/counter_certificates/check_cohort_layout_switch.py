"""Check a native layout-switch tariff against unrestricted schedules and authenticate real old-source switches."""

from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from check_cochange_resume import windows,wire_digest
from check_shared_window_genesis import config
from check_shared_window_service import wanted
from cochange_checkpoint import AREA,HOST,produce
from cochange_posting_index import source_step
from cochange_resume_session import body
import cochange_query_batch
from cohort_layout_switch import AdaptiveDirectory,Selector,SourceVersion,Version,source_transition
from multihead_repair_receiver import best_transport
from ownerless_cochange import lookup
from cochange_merkle_map import Session
from rfc_catalog_query import inclusion_path
import shared_manifest_source as carry
from shared_window_service import pack_questions
import shared_window_codec as codec


def audit_selector():
    choices = ((0,0),(0,1),(1,0),(0,6),(6,0),(4,5))
    checked = 0
    for n in range(1,7):
        for tasks in product(choices,repeat=n):
            w = Selector()
            # end in the exact state where service took place; no final reposition in this reference.
            a,b = 0,2
            for ca,cb in tasks:
                w.choose((ca,cb),2,unit=1)
                a,b = min(a,b+2)+ca,min(b,a+2)+cb
            assert w.charge<=3*min(a,b) and min(w.work)==min(a,b)
            checked+=1
    return checked


def actual(area):
    s,manifests,owned,_,prior,catalogue,_,_ = produce('go',2)
    first = owned.states[-1]
    loc = owned.membership.copy()
    seed_peaks = owned.peaks
    source = SourceVersion.seed(first)
    seed_store = owned.nodes.copy()
    posts = [owned.append(m)[0][2] for m in manifests[first.epoch:]]
    q = windows(s,len(manifests))
    ids = sorted({first.epoch,len(manifests),*(item[0] for item in q)})
    views = {i:s.views['ordinary'][i] for i in ids}
    golden = wire_digest(wanted(s,q))
    store,_,_,_,_,notes = config('go')
    trusted = (AREA/'go20/cohort.receipt').read_bytes()
    results = {}
    area.mkdir(parents=True,exist_ok=True)
    for forced in (None,(0,1),(1,0)):
        adaptive = AdaptiveDirectory(Version(1,source.core.births,source.core.groups),loc,
                                     seed_store.copy(),seed_epoch=first.epoch)
        state = source
        peaks = seed_peaks
        tail,work = [],[]
        for j,(m,changes) in enumerate(zip(manifests[first.epoch:],posts,strict=True)):
            before = [h for _,h in peaks]
            rows,end,peaks,clock = source_step(state.core,m,changes,before)
            packet,counts = adaptive.append(rows,j%2,force=forced[j] if forced else None)
            field = [b'CWstep01',changes,before,*packet]
            state = source_transition(state,m,field)
            assert (state.core.size,state.core.chain,state.core.births,state.core.groups)==(
                    end,clock,adaptive.state.births,adaptive.state.groups)
            tail.append([carry.encode([m]),field])
            work.append(counts)
        support = SimpleNamespace(nodes=adaptive.store,locator=SimpleNamespace(at=adaptive.hint))
        proof = cochange_query_batch.build(s,support,state.query_view(adaptive.store),views,q)
        payload = [b'CWcold01',trusted,prior,s.signature,body(first),list(inclusion_path(catalogue.at(catalogue.count),first.epoch-1)),
                   len(manifests),s.catalogues['ordinary'].prove(ids),tail,proof]
        wire = best_transport(payload)[0]
        label = 'selected' if forced is None else ''.join(map(str,forced))
        (area/(label+'.wire')).write_bytes(wire)
        with TemporaryDirectory() as td:
            root = Path(td)
            for asset in (store/'trust',notes):
                dst = root/asset
                dst.parent.mkdir(parents=True,exist_ok=True)
                dst.symlink_to(asset.resolve())
            (root/'stock').symlink_to(HOST)
            (root/'cohort.id').write_text((AREA/'approved.id').read_text().strip())
            (root/'BI.id').write_text(s.images['ordinary'])
            (root/'questions').write_bytes(codec.encode(pack_questions(q))[0])
            (root/'packet').write_bytes(wire)
            (root/'held').write_bytes(state.root())
            reader = Path(__file__).with_name('check_sampled_cohort_service.py').resolve()
            child = subprocess.run([sys.executable,reader,'read'],cwd=root,capture_output=True)
            assert child.returncode==0,child.stderr[-850:]
            assert child.stdout.decode().strip()==golden
        results[label] = dict(bytes=len(wire),directory=work,questions=len(q),digest=golden)
        if forced==(0,1):
            before = SourceVersion.seed(first)
            for j,m in enumerate(manifests[first.epoch:]):
                good = tail[j][1]
                bad = deepcopy(good)
                if j:
                    bad[3][1] = []
                else:
                    bad[4] = bad[4][1:]
                try:
                    source_transition(before,m,bad)
                except ValueError:
                    pass
                else:
                    raise AssertionError('accepted omitted original members or old subtree')
                before = source_transition(before,m,good)
    return results


def old_hints():
    # Force both representations, births while inactive, and old queries after further honest migrations.
    tracker = AdaptiveDirectory()
    states = []
    values = {}
    for t in range(25):
        changes = []
        for k in range(t+1):
            if k==t or (k*11+t)%5<2:
                value = sha256(bytes([k,t])).digest()
                changes.append((k,values.get(k),value))
                values[k] = value
        tracker.append(changes,int(t%4!=0),force=(t//3)%2)
        states.append(values.copy())
    count = 0
    for epoch,heads in enumerate(states,1):
        v = tracker.versions[epoch]
        node = Session(store=tracker.store)
        for k in range(27):
            if v.mode:
                value = lookup(node,v,k,tracker.hint(k,epoch))
            else:
                value = node.find(v.births,k)
            assert value == heads.get(k)
            count+=1
    return count


if __name__=='__main__':
    dest=Path(sys.argv[1])
    details=dict(schedules=audit_selector(),old_lookups=old_hints(),readers=actual(dest))
    (dest/'verified.json').write_text(json.dumps(details,indent=2)+'\n')
    print(details['schedules'],details['old_lookups'],{k:v['bytes'] for k,v in details['readers'].items()},flush=True)
