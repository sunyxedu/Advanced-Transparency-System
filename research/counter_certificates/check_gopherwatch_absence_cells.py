"""Issue fresh offline nonmembership requests inside gaps authenticated by the frozen live proofs."""

from base64 import b64encode
from hashlib import sha256
import json

from check_gopherwatch_frontier import AREA, freezes
from check_matched_vindex_pages import save_report
from gopherwatch_frontier_store import Store, expand, projection
from gopherwatch_parent_frontier import ROOT, graft, has
from packed_digit_runs import require
from vindex_cold_public import call, expand_proofs


def gap(p, a, b):
    return (1 << (256-p[0]))-(1 << (256-a[0]))-(1 << (256-b[0]))


def prepare(store):
    tree, _ = store.geometry[0]
    require(tree == store.geometry[1][0], 'different production skeletons need separate gap loads')
    cells = {p:gap(p,a,b) for p,(a,b) in tree.items() if gap(p,a,b)}
    k = next(i for i,(body,*_) in enumerate(store.rows[0]) if not body)
    _,path,_,_ = store.rows[0][k]
    existing,_ = graft(*path[:2])
    new = max((p for p in cells if p != existing),key=cells.__getitem__)
    waiting, fresh = {existing,new}, {}
    prefix = {p[1][:2] for p in waiting}
    require(min(p[0] for p in waiting) >= 16, 'different probe prefilter needed')
    # The deterministic real query strings are local test inputs, never registry entries or submissions.
    for nonce in range(10_000_000):
        key = f'example.org/gopherwatch-offline-audit/probe-{nonce}'
        digest = sha256(key.encode()).digest()
        if digest[:2] in prefix:
            route = 256,digest
            for p in tuple(waiting):
                a,b = tree[p]
                if has(route,p) and not has(route,a) and not has(route,b):
                    fresh[p] = key
                    waiting.remove(p)
            if not waiting:
                break
    require(not waiting, 'bounded offline query search did not hit both authenticated cells')
    return k,existing,cells,fresh


def issue(store, e, p):
    branch, _ = store.geometry[e]
    parent = {child:n for n,sides in branch.items() for child in sides}
    a,b = branch[p]
    path = [a,b]
    while p != ROOT:
        q = parent[p]
        a,b = branch[q]
        path.append(b if p == a else a)
        p = q
    get,work = store.resolver()
    return [b'',[[n,tag,get((e,0,(n,tag)))] for n,tag in path]],work


def run():
    _,keys,_,_,_,args,binary,_,_,_ = freezes()
    cut = json.loads(args.read_bytes())['dates'][-1]
    stores = {m:Store((AREA/(m+'.store')).read_bytes()) for m in ('direct','pair','one','frontier')}
    base = stores['direct']
    alias,original,cells,fresh = prepare(base)
    tests = []
    for e in (0,1):
        for p,key in fresh.items():
            require(key not in keys, 'already purchased native lookup')
            outputs = []
            for mode,store in stores.items():
                if p == original:
                    evidence,work = projection(store,[e],[keys[alias]])
                    row = expand([key],evidence)[2][0]
                else:
                    row, work = issue(store,e,p)
                proof = expand_proofs(store.heads[e],[row],[key])
                actual = call(binary,'offline',cut,store.raw_root,proof,[b64encode(v).decode() for v in store.raw_paths[e]])
                require(actual['Positions'] == {key:[]}, 'the stock verifier did not confirm the fresh absence')
                outputs.append(row)
                tests.append(dict(output=actual['Output'],input=actual['Input'],mode=mode,name=key,
                                  route=sha256(key.encode()).hexdigest(), reused_negative_path=p==original,
                                  provider_joins=work['joins'],provider_words=work['reads'],stock_proof_nodes=len(row[1])))
            require(all(r == outputs[0] for r in outputs), 'byte-different deployed freshness test')
    records = [dict(bits=p[0],prefix=p[1].hex(),cardinality=str(n)) for p,n in sorted(cells.items())]
    save_report(AREA/'absence-cells.json',dict(cells=records,union=str(sum(cells.values())),
        full_route_domain=str(1 << 256),original_gap=str(cells[original]),tests=tests,
        scope='Cardinality of disjoint authenticated SHA-256 coordinates. The two new names were generated '
              'locally and submitted only to the offline stock verifier, using genuine pre-existing signatures.'))
    print(len(cells),len(tests),list(fresh.values()),flush=True)


if __name__ == '__main__':
    run()
