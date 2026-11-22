"""Check every sparse root-only publication, including zero-output batches, against the terminal original order."""

import argparse,json
from hashlib import sha256
from pathlib import Path

from check_sorted_edit_edges import config
from live_validity_index import LiveValidity
from validity_history import History


def run(a):
    s,m,old=config(a)
    stream=LiveValidity();work=[];digest=sha256()
    for cut,frame in zip(m.cuts[1:],m.records,strict=True):
        wire,stats=stream.publish(cut.size,sorted(frame))
        digest.update(sha256(wire).digest())
        work.append(dict(end=cut.size,occurrences=len(frame),**stats,**stream.tree.last_work))
    dated=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)])
    assert stream.objects==dated.objects and stream.tree.head.digest==dated.root
    result=dict(calendar=work,root=dated.root.hex(),update_hash=digest.hexdigest(),p=len(dated.rows),distinct=len(dated.keys),
        sum={key:sum(row[key] for row in work) for key in ('old_frontier','old_cells','new_objects','private_update_bytes','perfect_joins','tail_joins')})
    (a.root/(a.case+str(a.end)+'-online.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return dict(frames=len(work),**result['sum'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'));a=p.parse_args()
    print(json.dumps(run(a)))
