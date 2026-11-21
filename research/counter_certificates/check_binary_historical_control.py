"""Compare exact old signed-log queries to the jointly updated ordinary Patricia posting map."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import binary_historical_control as ordinary
from causal_graph_cells import Cut
from check_causal_graph_log import original, reject
from check_signed_projection import load, write
from detached_graph_read import Trust
import external_prefix_caps as caps
from packed_digit_runs import require
from single_posting_merkle import Branch


def node_count(roots):
    seen = set()
    stack = [x for x in roots if x is not None]
    while stack:
        node = stack.pop()
        if id(node) not in seen:
            seen.add(id(node))
            if isinstance(node, Branch):
                stack.extend((node.left, node.right))
    return len(seen)


def prepare(a):
    p, tree, raw, names, frames, ends, info = original(a)
    trust = Trust(*load(a.graph, 'trust'))
    require(trust.rules().scope == p.scope, 'different original policy for binary comparison')
    archive = ordinary.Archive(p, trust, tree, raw)
    start = 0
    for frame, end in zip(frames, ends, strict=True):
        archive.append(frame, raw[start:end], names[start:end])
        start = end
    inp, claim = archive.job()
    (a.directory/'binary.input').write_bytes(inp)
    (a.directory/'binary.expected').write_bytes(claim)
    write(a.directory, 'views', [archive.issuance(i) for i in range(len(archive.states))])
    graph_requests, answers = load(a.graph, 'requests'), load(a.graph,'answers')
    prior = load(a.graph,'views')
    requests, strict, current, best = [], [], [], []
    for req, expected in zip(graph_requests, answers, strict=True):
        i, size, root, key, lo, hi, latest, _ = req
        state = archive.states[i].state
        native_cut = Cut.parse(prior[i][2])
        require(root == tree.at(size).root and (native_cut.size,native_cut.raw,native_cut.continuation)
                == (state.size,state.raw,archive.states[i].vm),
                'different original RFC tree in control')
        matched = [*req[:-1], state.mapping]
        requests.append(matched)
        for dst, use_current in ((strict,False), (current,True)):
            wire = archive.query(i,size,key,lo,hi,latest,current=use_current)
            values = ordinary.read((p,archive.states[-1],None,None),i,state,matched,wire,current=use_current)
            require(sha256(caps.encode(values)).digest() == expected, 'ordinary control returned different raw bytes')
            dst.append(wire)
        best.append(archive.best(i,size,key,lo,hi,latest))
    for key, value in (('requests',requests), ('strict',strict), ('current',current), ('best',best)):
        write(a.directory,key,value)
    return dict(cases=len(requests), group_updates=sum(len(x[0]) for x in archive.versions.values()),
                distinct_keys=len(archive.versions), historic_patricia_nodes=node_count(archive.native),
                current_patricia_nodes=node_count(archive.native[-1:]), source_through=ends[-1],
                external_signed_size=info['external_signed_size'])


def check(a):
    d = a.directory
    trust = Trust(*load(a.graph, 'trust'))
    result = ordinary.verify_source(trust, a.binary_image.read_text().strip(), a.receipts, a.receipt_host,
                                    load(a.graph,'signed-head'), a.sumdb)
    views = [ordinary.at(result, *v) for v in load(d,'views')]
    requests, answers = load(d,'requests'), load(a.graph,'answers')
    require(len(requests) == len(answers) == len(load(a.graph,'requests')), 'unmatched binary workloads')
    out = dict(cases=len(requests), raw_sizes=[s.size for s in views], signed_size=result[2],
               binary_receipt_bytes=sum(f.stat().st_size for f in a.receipts),
               candidate_packet_bytes=sum(map(len,load(a.graph,'packets'))))
    for tag in ('strict','current'):
        packets = load(d,tag)
        returned = 0
        for req, wire, expected in zip(requests, packets, answers, strict=True):
            i = req[0]
            answer = ordinary.read(result, i, views[i], req, wire, current=tag=='current')
            require(sha256(caps.encode(answer)).digest() == expected, 'wrong signed original record')
            returned += len(answer)
        out[tag+'_bytes'] = sum(map(len, packets))
        out['returned'] = returned
        altered = [*requests[0][:-1], bytes(32)]
        reject(lambda: ordinary.read(result,altered[0],views[altered[0]],altered,packets[0],current=tag=='current'))
    best=load(d,'best')
    for req, packet, golden in zip(requests,best,answers,strict=True):
        i=req[0]
        answer=ordinary.read_best(result,i,views[i],req,packet)
        require(sha256(caps.encode(answer)).digest()==golden,'different certified ordinary covering result')
    out['best_bytes']=sum(map(len,best))
    return out


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('action', choices=('prepare','check'))
    for arg in ('directory','graph'):
        cli.add_argument('--'+arg,type=Path,required=True)
    for arg in ('corpus','wasm','reader','verifier','image','receipt-host','sumdb','pause-host','binary-image'):
        cli.add_argument('--'+arg,type=Path)
    cli.add_argument('--paused', type=Path, nargs='+')
    cli.add_argument('--receipts', type=Path, nargs='+')
    cli.add_argument('--prefix-receipt',type=Path)
    cli.add_argument('--cuts', type=int, nargs='+')
    cli.add_argument('--ct-log', choices=('sabre','argon'))
    cli.add_argument('--bits', type=int, default=6)
    a = cli.parse_args()
    a.directory.mkdir(exist_ok=True, parents=True)
    print(json.dumps((prepare if a.action=='prepare' else check)(a)))
