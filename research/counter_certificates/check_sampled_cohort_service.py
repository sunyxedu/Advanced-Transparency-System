"""Cold independently pinned readers for four sampling histories on actual source manifests and historic keys."""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_cochange_resume import windows,wire_digest
from check_shared_window_genesis import config
from check_shared_window_service import wanted
from cochange_checkpoint import AREA,HOST,produce
from cochange_resume_session import body
import cochange_query_batch
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from rfc_catalog_query import inclusion_path
import sampled_cohort_index as sampled
from sampled_cohort_service import receive
import shared_manifest_source as carry
from shared_window_service import pack_questions,read_questions
import shared_window_codec as codec


def child():
    _,trust,_,_,_,notes = config('go')
    q = read_questions(codec.decode(Path('questions').read_bytes()))
    values = receive(trust,Path('cohort.id').read_text().strip(),Path('BI.id').read_text().strip(),
                     Path('stock').resolve(),notes,q,transport(Path('packet').read_bytes()),
                     held_root=Path('held').read_bytes())
    print(wire_digest(values))


def run(area):
    s,manifests,owned,_,prior,catalogue,_,_ = produce('go',2)
    first = owned.states[-1]
    honest = first.epoch
    loc = owned.membership.copy()
    peaks = owned.peaks
    seed_nodes = owned.nodes.copy()
    updates = [owned.append(m)[0][2] for m in manifests[honest:]]
    target = len(manifests)
    assert target-honest==2
    q = windows(s,target)
    ids = sorted({honest,target,*(item[0] for item in q)})
    views = {i:s.views['ordinary'][i] for i in ids}
    source = (AREA/'go20/cohort.receipt').read_bytes()
    golden = wire_digest(wanted(s,q))
    store,_,_,_,_,notes = config('go')
    img = (AREA/'approved.id').read_text().strip()
    output = {}
    area.mkdir(parents=True,exist_ok=True)
    for bits in ((0,0),(0,1),(1,0),(1,1)):
        archive = sampled.Archive(first,seed_nodes.copy(),loc,peaks)
        tail,stats = [],[]
        for m,post,bit in zip(manifests[honest:],updates,bits,strict=True):
            transition,work = archive.append(m,post,bit)
            tail.append([carry.encode([m]),transition])
            stats.append(work)
        core = archive.latest.core
        proof = cochange_query_batch.build(s,archive,core,views,q)
        packet = [b'CScold01',source,prior,s.signature,body(first),list(inclusion_path(catalogue.at(catalogue.count),honest-1)),
                  target,s.catalogues['ordinary'].prove(ids),tail,proof]
        wire = best_transport(packet)[0]
        tag = ''.join(map(str,bits))
        (area/(tag+'.wire')).write_bytes(wire)
        with TemporaryDirectory() as td:
            root = Path(td)
            for asset in (store/'trust',notes):
                linked = root/asset
                linked.parent.mkdir(exist_ok=True,parents=True)
                linked.symlink_to(asset.resolve())
            (root/'stock').symlink_to(HOST)
            (root/'cohort.id').write_text(img)
            (root/'BI.id').write_text(s.images['ordinary'])
            (root/'questions').write_bytes(codec.encode(pack_questions(q))[0])
            (root/'packet').write_bytes(wire)
            (root/'held').write_bytes(archive.latest.root())
            run = subprocess.run([sys.executable,Path(__file__).resolve(),'read'],cwd=root,capture_output=True)
            assert run.returncode==0,run.stderr[-800:]
            assert run.stdout.decode().strip()==golden
        output[tag] = dict(bytes=len(wire),root=archive.latest.root().hex(),groups=core.groups.count,
                           steps=stats,queries=len(q),answer=golden)
        if bits==(0,1):
            failures = {}
            for name in ('false old group','different decision calendar','different originally held auxiliary'):
                bad = caps.decode(caps.encode(packet))
                requests = deepcopy(q)
                if name=='false old group':
                    hints = next(step[1][2] for step in bad[8] if step[1][2])
                    j = next((j for j,g in enumerate(hints) if g is not None),0)
                    hints[j] = 1<<63
                elif name=='different decision calendar':
                    bad[8][0][1][1] ^= 1
                else:
                    requests[-1] = [*requests[-1][:-1],bytes(32)]
                try:
                    receive(s.trust,img,s.images['ordinary'],s.host,s.notes,requests,bad,held_root=archive.latest.root())
                except ValueError as error:
                    failures[name]=str(error)
                else:
                    raise AssertionError(name)
            output[tag]['rejected'] = failures
    (area/'verified.json').write_text(json.dumps(output,indent=2)+'\n')
    print({k:(v['bytes'],v['groups']) for k,v in output.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action');p.add_argument('output',nargs='?',type=Path)
    a=p.parse_args()
    child() if a.action=='read' else run(a.output)
