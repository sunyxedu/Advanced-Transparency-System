"""Compare all projected row, header and birth hashes with reachable objects in a genuine native forest implementation."""

import json
from base64 import b64decode
from pathlib import Path

from age_hash_forest import Link
from bench_temporal_native_source import ROOT,inputs
from check_shared_native_histories import obtain
from checkpoint_manifest import from_leaves
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from scaled_go_direct_source import CALENDAR,CORPUS
from shared_window_genesis import GroupIndex
import shared_window_codec as codec
from shared_window_service import read_questions
from single_posting_merkle import Branch,fork_hash
from temporal_native_fold import collect,finish_rows


def check():
    prior=obtain('go',128);policy=prior.trust
    labels=caps.decode(Path('tmp/go-scaled-direct-2026-11-22/native-labels.cbor').read_bytes())
    raw=json.loads(CORPUS.read_bytes())['Texts']
    state=GroupIndex(policy.rules());suite=state.rows.suite
    history=[(state.rows.head,state.births.node,state.root)];groups=[];base=0;counts=[0]
    for e,end in enumerate(CALENDAR,1):
        leaves=[TreeHash.leaf(b64decode(v,validate=True)) for v in raw[base:end]]
        _,pairs=from_leaves(policy.policy,base,leaves,labels[base:end])
        groups.extend((k,e,counts[-1]+j,v.ref) for j,(k,v) in enumerate(pairs))
        state.append(pairs);history.append((state.rows.head,state.births.node,state.root))
        base=end;counts.append(len(groups))
    assert [v[-1] for v in history[:len(prior.views['grouped'])]]==[v.root for v in prior.views['grouped']]
    checked={}
    ordered=sorted(groups)
    for label in ('allpins','archive','fullkeys'):
        _,_,req,_=inputs('large','grouped',label);q=read_questions(codec.decode(req.read_bytes()))
        times=sorted({v[0] for v in q});sizes=[counts[e] for e in times]
        staged=[];_,registry,meta=collect(ordered,times,sizes,policy.rules(),staged.append,ordinary=False)
        roots,fees=finish_rows(sorted(staged,key=lambda v:v.ordinal),sizes,policy.rules(),registry)
        links=set();forks=set();birth=set();root_inputs=set()
        for i,r in zip(times,roots,strict=True):
            header,pat,expected=history[i];assert r==expected
            root_inputs.add((counts[i],header.value))
            while isinstance(header,Link) and header.value not in links:
                links.add(header.value)
                assert header.value==suite.header(header.height,header.block.value,header.tail.value)
                todo=[(header.height,header.block)]
                while todo:
                    h,node=todo.pop()
                    if h and node.value not in forks:
                        assert node.value==suite.join(h,node.left.value,node.right.value)
                        forks.add(node.value);todo.extend(((h-1,node.left),(h-1,node.right)))
                header=header.tail
            todo=[pat]
            while todo:
                node=todo.pop()
                if isinstance(node,Branch) and node.digest not in birth:
                    assert node.digest==fork_hash(node.bit,node.left.digest,node.right.digest)
                    birth.add(node.digest);todo.extend((node.left,node.right))
        assert (len(links),len(forks),len(birth))==(fees['row_headers'],fees['row_forks'],meta['birth_forks'])
        checked[label]=dict(slots=len(times),groups=len(groups),native_row_roots=len(root_inputs),native_header_inputs=len(links),
                            native_fork_inputs=len(forks),native_birth_inputs=len(birth),peak_history_entries=fees['row_frontier_runs'])
    checked['source']=dict(external_signed_log_size=prior.sources['ordinary'][2],records=CALENDAR[-1],stateful_policy=policy.policy.hex(),
                            earlier_independently_issued=[v.cut.size for v in prior.views['grouped']])
    return checked


if __name__=='__main__':
    result=check();(ROOT/'large-bg-independent.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result))
