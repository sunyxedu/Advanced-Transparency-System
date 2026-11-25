"""Native same-input costs of deterministic joining and grouped postings on both shifted families."""

import argparse
from hashlib import sha256
import json

from catalog_splice_epoch import publish as ranked
from check_ordered_catalog_splice import three_runs,two_names
from full_avl_catalog_control import publish as avl
from grouped_catalog_control import Grouped, verify_grouped
from ordered_catalog_receipt import digest
from ordered_catalog_splice import leaf


def run(h,kind):
    keys=three_runs(h) if kind=='three' else two_names(h)[0]
    facts=[leaf(k,i,sha256(i.to_bytes(8,'big')).digest()) for i,k in enumerate(keys)]
    out={}
    for mode in ('splice','perfect','avl-split','avl-runs'):
        op=avl if mode.startswith('avl') else ranked
        nodes,_,stats=op([],facts,mode)
        out[mode]=dict(joins=stats['joins'],height=nodes[0].head.height,
                       native_sha=len(facts)+2*stats['joins'])
    for mode in ('avl','median'):
        tracker=Grouped(mode)
        nodes,packet,st=tracker.publish([],facts)
        require_pin=[digest(v.tree) for v in nodes]
        verified,_=verify_grouped(0,[],facts,packet,mode=mode,claimed=require_pin)
        assert verified==require_pin
        actual=st['posting_atoms_evaluated']+st['posting_joins_evaluated']
        out['group-'+mode]=dict(directory_joins=st['directory_joins'],key_height=nodes[0].tree.head.height,
            posting_atoms=st['posting_atoms_evaluated'],posting_joins=st['posting_joins_evaluated'],
            native_sha=st['directory_leaf_hashes']+2*st['directory_joins']+2*actual)
    return dict(kind=kind,height=h,rows=len(facts),distinct_names=len(set(keys)),costs=out)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--heights',type=int,nargs='+',default=[8,10,12])
    args=p.parse_args()
    print(json.dumps([run(h,family) for h in args.heights for family in ('two','three')],indent=2))
