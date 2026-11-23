"""Use only serialized retained path hashes in the ordinary per-key historical response generator."""

import argparse
from copy import copy
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from alphabetic_source import compact_claim
from check_shared_native_histories import querysets
from check_shared_successor import material
from check_shared_successor_cold import detached
import external_prefix_caps as caps
import extended_successor as chain
from native_crossover_reader import carriage
import shared_chronology_evidence as raw
import shared_successor_queries as service
from shared_window_service import pack_questions, release
import shared_window_codec as codec
from snapshot_window_service import parameters
from successor_path_archive import PathChoices, all_demands, dump, load, retain, session_stops, stop


def inspect(case, n, dest):
    data, index, parent, cert, _, _ = material(case,n)
    sizes = (index.occ.count,index.term.count)
    start = perf_counter()
    model = PathChoices(sizes,all_demands(index))
    picked = model.solve()
    elapsed = perf_counter()-start
    dest = dest/(case+str(n))
    dest.mkdir(parents=True,exist_ok=True)
    terminals = {(1,i) for i in range(index.term.count)}
    selections = dict(immediate=terminals|{(0,i) for i in range(index.occ.count)},
                      alternating=terminals|{stop(index,k,j) for k,ps in index.by_key.items()
                                             for j in range(len(ps)-2,-1,-2)},cut=picked.points)
    report = dict(occurrences=sizes[0],terminals=sizes[1],requirements=picked.requirements,flow_nodes=picked.nodes,
                  twice_lower=picked.twice_lower,flow_words=picked.words,flow_seconds=elapsed,archives={},queries={})
    selected_archives = {}
    for label,selected in selections.items():
        tables = retain(index,selected)
        encoded = dump(selected,tables)
        store = dest/(label+'.archive')
        store.write_bytes(encoded)
        opened,recovered = load(store.read_bytes(),sizes)
        assert opened == selected and all(a.words == b.words for a,b in zip(tables,recovered,strict=True))
        words = sum(len(t.words) for t in recovered)
        assert words == model.cost(selected)
        report['archives'][label] = dict(words=words,bytes=len(encoded),points=len(selected),
                                         occurrence_words=len(tables[0].words),terminal_words=len(tables[1].words))
        selected_archives[label] = opened,recovered
    choices = querysets(data,case,n)
    for name,(q,gold) in choices.items():
        tx = {}
        request = dest/(name+'.request')
        request.write_bytes(codec.encode(pack_questions(q))[0])
        problem,header = service.prepare(data,index,'ordinary',q)
        old = data.sources['ordinary']
        ids = sorted({old[1].index,*(req[0] for req in q)})
        views = {i:data.views['ordinary'][i] for i in ids}
        size,raw_root,_ = release('ordinary',views[old[1].index])
        normalized,pins = parameters('ordinary',old,views,q,size,raw_root)
        known = {v.size:v.raw for v in views.values()}
        for label,(selected,tables) in selected_archives.items():
            a = copy(index)
            a.occ,a.term = tables
            p = copy(problem)
            p.index = a
            plans = session_stops(p,selected)
            body,work = chain.make(p,plans,data.raw,compact=True)
            combined = [*header,body]
            # Large calendar is staged without an unconditional 49k semantic receipt.
            # Verify the key proof in process against the actual source roots and the shared original raw evidence.
            answers = chain.read(sizes[0],len(index.names),index.occ.root(),index.term.root(),p.queries,n,
                                 lambda bodies:raw.verify(pins,known,bodies,header[2]),body)
            vector = [sha256(caps.encode(answers[k,l,h,f])).digest() for k,l,h,f in normalized]
            assert vector == gold
            metrics = dict(warm=len(codec.encode(combined)[0]),transitions=work['edges'],chain_seeds=work['seeds'])
            if cert:
                sw,br,_ = carriage([b'SCshare1',cert.read_bytes(),data.signature,
                                    [1,parent,compact_claim('ordinary',old,q),combined]])
                proof = dest/(name+'-'+label+'.wire')
                proof.write_bytes(min((sw,br),key=len))
                received = detached(case,'ordinary',request,proof)
                assert received.returncode == 0, received.stderr[-700:]
                assert caps.decode(received.stdout) == gold
                metrics['cold'] = proof.stat().st_size
            tx[label] = metrics
        report['queries'][name] = dict(questions=len(q),measurements=tx)
    (dest/'verified.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,n,report['archives'],'lower bound x2',picked.twice_lower,flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('n',type=int)
    parser.add_argument('out',type=Path)
    args = parser.parse_args()
    inspect(args.case,args.n,args.out)
