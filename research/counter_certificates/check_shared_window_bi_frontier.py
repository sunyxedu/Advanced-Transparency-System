"""Check the ordinary BI replay frontier against the original native proof archive and held roots."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_shared_window_genesis import config, count_python_sha256, inputs, SETS
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_binary_control as binary

import nested_postings as hist
import nested_terminal as term
from packed_digit_runs import require
import shared_window_genesis as replay


def typed_roots(n=2048):
    full=term.Archive()
    compact=term.Frontier()
    pos=0
    for i in range(n):
        group=hist.Group()
        for _ in range(1+(i%5)):
            group.append(hist.Node.single(pos,sha256(pos.to_bytes(8,'big')).digest()))
            pos+=2
        node=group.root()
        full.add(node)
        require(compact.append_leaf(node.ref)==full.top.item,'different typed native MMB root')
        meta=compact.accounting()
        require(meta['retained_mountains']==0 and compact.maximum_joins<=5 and
                meta['current_peaks']==(i+2).bit_length()-1,'incorrect live MMB bounds')
    return dict(groups=n,old_terminal_parts=len(full.nodes)-1,old_occurrences=pos//2,live=meta)


def frames():
    full=binary.Archive(joint_only=True)
    live=replay.BinaryIndex()
    labels,rows,leaves=[],[],[]
    ends=(1,13,140,142,405,692)
    keys=[b'k'+str(i).encode() for i in range(17)]
    for p in range(ends[-1]):
        names=[] if p%11==0 else [keys[p%3],keys[p%9],keys[p%17]]
        labels.append(names)
        rows.append(p.to_bytes(3,'big'))
        leaves.append(TreeHash.leaf(rows[-1]))
    def mapper(records):
        return [labels[int.from_bytes(row,'big')] for row in records]
    positions={k:[] for k in keys}
    old_nodes=set()
    start=0
    for end in ends:
        _,nodes=manifest.from_leaves(bytes(32),start,leaves[start:end],labels[start:end])
        full.add(nodes)
        live.frame(start,end,rows,leaves,mapper,set(keys),positions)
        require(live.root==full.joint.root,'different real-frame BI root')
        start=end
    require(positions=={k:[p for p,names in enumerate(labels) if k in names] for k in keys},
            'different streamed original positions')
    # Examine the actual archived object graph, including shared original leaves used by several names.
    pending=[part.history for v in full.ends.values() for part in v.nodes if part is not None]
    while pending:
        node=pending.pop()
        if id(node) in old_nodes:
            continue
        old_nodes.add(id(node))
        pending.extend(node.children or ())
    work=live.accounting()
    incidents=sum(len(set(names)) for names in labels)
    require(work['emitting_records']+incidents-work['terminal_inputs']+work['terminal_joins']==len(old_nodes)
            and work['terminal_inputs']+work['terminal_joins']==sum(len(v.nodes)-1 for v in full.ends.values()),
            'incorrect archival memory attribution')
    return dict(records=len(rows),occurrences=incidents,old_history_nodes=len(old_nodes),frontier=work)


def genuine(case,folder):
    _,trust,calendar,wasm,reader,go=config(case)
    result={}
    for name in SETS:
        q,expected,request_wire=inputs(case,'ordinary',name)
        count=replay.public_request(calendar,q)[2]
        wire=(folder/f'{count}-installed').read_bytes()
        with count_python_sha256() as counts:
            answers,work=replay.read(trust,'ordinary',calendar,q,wire,reader,wasm,go)
        require([sha256(caps.encode(r)).digest() for r in answers]==expected,'different raw pinned historical answer')
        fixed=work['bi_frontier']
        result[name]=dict(work=work,python_sha256=counts,cold_response=len(wire),request_wire=request_wire,
                          original_output_bytes=sum(len(v) for a in answers for _,v in a),
                          archive_parts=fixed['terminal_inputs']+fixed['terminal_joins'],
                          archive_history_nodes=fixed['emitting_records']+work['key_occurrences']
                                                -fixed['terminal_inputs']+fixed['terminal_joins'])
    (folder/'bi-frontier.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--case',choices=('sabre','go'))
    cli.add_argument('--output',type=Path,default=Path('tmp/raw-genesis-window-2026-11-22'))
    args=cli.parse_args()
    if args.case:
        print(genuine(args.case,args.output/args.case)['dense']['work']['bi_frontier'])
    else:
        print(json.dumps(dict(typed=typed_roots(),frames=frames()),indent=2))
