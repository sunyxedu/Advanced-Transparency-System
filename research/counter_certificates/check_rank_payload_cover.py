"""Verify the cubic-cover payload-routing instance under two real native publication boundaries."""

from hashlib import sha256
from itertools import combinations
import json
from struct import pack
from types import SimpleNamespace

import binary_historical_control as binary
from check_rank_envelope_batch import expansions
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import fork_checkpoint as carry
from rank_batch_service import directory, directory_read
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
import rank_bulk_codec as bulk
from rank_page_cover import Directory
from shared_manifest_source import from_binary_job


def source_record(index, names):
    return (pack(">QB",index,len(names)) + b"".join(bytes([len(k)])+k for k in names)
            + sha256(b"cover fixture record"+pack(">Q",index)).digest())


def project(record):
    offset, names = 9, []
    for _ in range(record[8]):
        n = record[offset]
        names.append(record[offset+1:offset+1+n])
        offset += 1+n
    assert offset+32 == len(record) and tuple(sorted(set(names))) == tuple(names)
    return names


def audited_history(raw, cuts):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    n = len(raw)
    assert cuts and cuts[-1]==n
    tree = Directory(TreeHash, True)
    for item in raw:
        tree.append_leaf(TreeHash.leaf(item))
    sk = Ed25519PrivateKey.from_private_bytes(sha256(b"public local-test signing key").digest())
    pins = {}
    for size in cuts:
        digest = tree.at(size).root
        message = b"rank-cover/original/v1"+pack(">Q",size)+digest
        sk.public_key().verify(sk.sign(message), message)
        pins[size] = digest

    # A fully disclosing source auditor runs the prescribed parser on the original
    # bytes under both mandatory heads. No purported proving-system receipt is used.
    policy = sha256(b"rank-cover/v1/ordered-length-delimited-labels").digest()
    image = sha256(b"rank-cover/v1/public-replay").digest()
    trust = Trust("local-rank-cover",policy,carry.EMPTY_CHAIN,image,n.bit_length()+1,"local-replay",(0,0,2))
    p = trust.rules()
    arch = binary.Archive(p,trust,tree,raw)
    chain, begin, manifests = carry.EMPTY_CHAIN, 0, []
    for end in cuts:
        record_rows = raw[begin:end]
        names = [project(item) for item in record_rows]
        mft, _ = manifest.make(policy,begin,record_rows,names)
        statement = mft.statement()
        after = carry.append(chain,statement)
        arch.append(SimpleNamespace(before=chain,after=after,journal=statement),record_rows,names)
        assert arch.states[-1].state.size == end and arch.states[-1].state.raw == pins[end]
        manifests.append(mft)
        chain, begin = after, end
    native, _ = arch.job()
    assert from_binary_job(trust,native) == tuple(manifests)
    source = p, arch.states[-1], n, pins[n]
    for i in range(1,len(cuts)+1):
        assert binary.at(source,*arch.issuance(i)) == arch.states[i].state
    return tree,pins,arch,source


def build_fixture(vertices, edges, *, guards=False):
    m = len(edges)
    vertex = tuple(f"v{i:04x}".encode() for i in range(vertices))
    requester = tuple(f"z{i:04x}".encode() for i in range(m))
    positions = [16*(i+1)+1 for i in range(m)]
    labels = {p:sorted((vertex[u],vertex[v],requester[e])) for e,(p,(u,v)) in enumerate(zip(positions,edges,strict=True))}
    next_pos = 16*(m+1)
    guard_items = {}
    if guards:
        span = 1 << next_pos.bit_length()
        for i, name in enumerate(vertex):
            first = min(p for p, edge in zip(positions, edges, strict=True) if i in edge)
            guard = first + span
            key = f"g{guard:x}".encode()
            guard_items[key] = guard
            labels.setdefault(guard,[key]).append(name)
            labels[guard].sort()
        next_pos = max(guard_items.values())+1
    for key in vertex:
        labels[next_pos] = [key]
        next_pos += 1
    for key in requester:
        for _ in range(3):
            labels[next_pos] = [key]
            next_pos += 1
    t = 1 << next_pos.bit_length()
    n = 2*t
    labels[n-1] = [b"new-unqueried-key"]
    raw = [source_record(i,labels.get(i,())) for i in range(n)]
    tree,pins,arch,_ = audited_history(raw,(t,n))
    assert arch.states[1].state.mapping != arch.states[2].state.mapping
    queries = {key:[(t,0,1,False)] for key in vertex}
    queries.update({key:[(t,p,p+1,False)] for key,p in zip(requester,positions,strict=True)})
    claim = {key:() for key in vertex} | {key:(pos,) for key,pos in zip(requester,positions,strict=True)}
    for key,pos in guard_items.items():
        queries[key],claim[key]=[(t,pos,pos+1,False)],(pos,)
    refs = directory_read(arch.states[-1].state.mapping,queries,directory(arch,queries))
    nodes = {key:(arch.base.index.ends[route(key)].top.history,) for key in queries}
    assert all(tuple(node.ref for node in forest) == refs[key] for key,forest in nodes.items())
    for key,forest in nodes.items():
        root,=forest
        if key in guard_items:
            assert root.ref.count==1 and root.children is None
        else:
            assert tuple(c.ref.count for c in root.children) == ((4,1) if guards and key in vertex else (2,2))
    return raw, tree, pins, nodes, refs, vertex, queries, claim


def minimum_cover(vertices, edges):
    for k in range(vertices+1):
        for chosen in combinations(range(vertices),k):
            if all(u in chosen or v in chosen for u,v in edges):
                return k
    raise AssertionError("missing graph cover")


def check(vertices, edges):
    assert all(sum(i in edge for edge in edges) == 3 for i in range(vertices))
    raw,tree,pins,nodes,refs,vertex,queries,claim = build_fixture(vertices,edges)
    wanted = set().union(*claim.values())
    examined = 0
    for key, forest in nodes.items():
        root, = forest
        table = {}
        demand = joint.Demand(queries[key],claim[key],pins)
        assert not demand.uncertain(root.ref)
        for opened, auth in expansions(key,root,root,demand,wanted):
            data = bytearray()
            joint._post_packet({key:forest},(key,),opened,data)
            mask = frozenset(auth)
            table[mask] = min(table.get(mask,len(data)),len(data))
            examined += 1
        available = frozenset.union(*table)
        assert len(available) == (3 if key in vertex else 1) and table[frozenset()] == 1
        best = 71 if key in vertex else 109
        assert table[available] == best
        for pos in available:
            assert min(n for mask,n in table.items() if pos in mask) == best
    m, tau = len(edges), minimum_cover(vertices,edges)
    prices = {}
    for label, codec, flags in (("fixed",joint,(m+7)//8), ("inferred",inferred,1)):
        wire, stats = codec.encode(tree.at(len(raw)),nodes,queries,claim,pins,raw)
        answers, measured = codec.read(len(raw),refs,queries,pins,wire)
        assert stats["raw_openings"] == 0
        for key, requests in queries.items():
            for size,low,high,latest in requests:
                assert answers[key,size,low,high,latest] == tuple((p,raw[p]) for p in claim[key])
        structural = measured["bytes"]-measured["table_bytes"]
        assert structural == 8 + flags + 32 + vertices + m + 70*tau
        prices[label] = structural
    return dict(vertices=vertices,edges=m,cover=tau,original_sizes=tuple(pins),checked_local_encodings=examined,
                original_roots=[digest.hex() for digest in pins.values()],structural_bytes=prices)


def complete_flags(key, root, node, opened):
    prefix=(key,id(root),id(node))
    if prefix not in opened:
        return False,[]
    if node.children is None:
        return True,[]
    left,right=node.children
    a,first=complete_flags(key,root,left,opened)
    b,second=complete_flags(key,root,right,opened)
    full=a and b
    return full,first+second+([(*prefix,"bulk")] if full else [])


def guarded(vertices, edges):
    raw,tree,pins,nodes,refs,vertex,queries,claim = build_fixture(vertices,edges,guards=True)
    wanted=set().union(*claim.values())
    h=32
    width=bulk.size(len(raw))
    tau=minimum_cover(vertices,edges)
    guards=sum(key.startswith(b"g") for key in nodes)
    prices={}
    examined=0
    for derive in (False,True):
        extra=0
        for key,forest in nodes.items():
            root,=forest
            best={}
            demand=joint.Demand(queries[key],claim[key],pins)
            for opened, auth in expansions(key,root,root,demand,wanted):
                _,flags=complete_flags(key,root,root,opened)
                for mask in range(1 << len(flags)):
                    take=opened | {f for j,f in enumerate(flags) if mask>>j & 1}
                    body=bytearray()
                    joint._post_packet({key:forest},(key,),take,body,derive_roots=derive,bulk_width=width)
                    bound=frozenset(auth)
                    best[bound]=min(best.get(bound,len(body)),len(body))
                    examined+=1
            if key in vertex:
                left=root.children[0].ref
                subset=bulk.subset(left.first,left.last,4)[1]
                four=min(1+3*width+subset,3+4*width)
                assert four < h
                active=2+width+h+four
                available=frozenset.union(*best)
                assert len(available)==4 and best[available]==active
                assert best[frozenset()]==(1+3*width+h if derive else 1)
                edge_positions={pos for label, ps in claim.items() if label.startswith(b"z") for pos in ps}
                assert all(min(v for mask,v in best.items() if pos in mask)==active
                           for pos in available & edge_positions)
                charge=active-best[frozenset()]
                assert not extra or extra==charge
                extra=charge
        wire,stats=inferred.encode(tree.at(len(raw)),nodes,queries,claim,pins,raw,derive_roots=derive,bulk=True)
        def match(actual):
            assert {k:tuple(value) for k,value in actual.items()}==refs
        expected={k:(None,)*len(v) for k,v in refs.items()} if derive else refs
        answers,actual=inferred.read(len(raw),expected,queries,pins,wire,bind_roots=match if derive else None)
        assert stats["raw_openings"]==0
        for key,rs in queries.items():
            for size,lo,hi,last in rs:
                assert answers[key,size,lo,hi,last]==tuple((p,raw[p]) for p in claim[key])
        closed=(vertices+len(edges))*(1+3*width+h) + guards*(1+width) if derive else len(nodes)
        score=actual["bytes"]-actual["table_bytes"]
        assert score==8+1+32+closed+extra*tau
        prices["inline" if derive else "known"]=dict(activation=extra,score=score)
    return dict(vertices=vertices,edges=len(edges),cover=tau,sizes=tuple(pins),guards=guards,
                checked_encodings=examined,prices=prices)


def general_sets(universe, family):
    """Small native members of the growing-hash family, including unequal original set sizes."""
    d = 1 << (max(map(len,family))-1).bit_length()
    sets = tuple(f"s{i}".encode() for i in range(len(family)))
    ask = tuple(f"e{i}".encode() for i in range(universe))
    dummy = tuple(f"h{i}".encode() for i in range(d))
    edge_positions = [16*(i+1)+1 for i in range(universe)]
    base = 16*(universe+1)
    extra_positions = list(range(base,base+d))
    labels = {p:sorted([ask[i]]+[s for s,subset in zip(sets,family,strict=True) if i in subset])
              for i,p in enumerate(edge_positions)}
    for i,p in enumerate(extra_positions):
        labels[p] = sorted([dummy[i]]+[s for s,subset in zip(sets,family,strict=True) if i<d-len(subset)])
    next_pos = base+d
    for s in sets:
        labels[next_pos] = [s]
        next_pos+=1
    for key in ask:
        for _ in range(3):
            labels[next_pos] = [key]
            next_pos+=1
    t=1 << next_pos.bit_length()
    n=2*t
    labels[n-1]=[b"later"]
    raw=[source_record(i,labels.get(i,())) for i in range(n)]
    tree,pins,arch,_=audited_history(raw,(t,n))
    keys=(*sets,*ask,*dummy)
    refs=directory_read(arch.states[-1].state.mapping,keys,directory(arch,keys))
    nodes={key:(arch.base.index.ends[route(key)].top.history,) for key in keys}
    assert all(tuple(v.ref for v in value)==refs[key] for key,value in nodes.items())
    pairs=dict(zip((*ask,*dummy),(*edge_positions,*extra_positions),strict=True))
    queries={key:[(t,0,1,False)] for key in sets} | {key:[(t,p,p+1,False)] for key,p in pairs.items()}
    claim={key:() for key in sets} | {key:(p,) for key,p in pairs.items()}
    count=next(len(c) for k in range(len(family)+1) for c in combinations(family,k)
               if {e for subset in c for e in subset}==set(range(universe)))
    cost=32+d*(8+2)+8
    assert d*(8+2)-1 < 32 and cost < 3*32
    wire,_=joint.encode(tree.at(n),nodes,queries,claim,pins,raw)
    answers,stats=joint.read(n,refs,queries,pins,wire)
    assert all(answers[key,size,lo,hi,last]==tuple((p,raw[p]) for p in claim[key])
               for key,rs in queries.items() for size,lo,hi,last in rs)
    actual=stats["bytes"]-stats["table_bytes"]
    initial=8+(len(pairs)+7)//8+32+len(keys)
    assert actual==initial+cost*count and stats["raw_openings"]==0
    return dict(universe=universe,padded=d,original_sizes=tuple(pins),sets=len(sets),cover=count,
                activation=cost,fixed_structural_bytes=initial,structural_bytes=actual)


if __name__ == "__main__":
    cases=((4,list(combinations(range(4),2))), (6,[(i,j) for i in range(3) for j in range(3,6)]),
           (6,[(0,1),(1,2),(0,2),(3,4),(4,5),(3,5),(0,3),(1,4),(2,5)]))
    examples=[general_sets(2,((0,1),(0,),(1,))),general_sets(3,((0,1),(1,2),(0,),(2,)))]
    print(json.dumps(dict(literal=[check(n,g) for n,g in cases], bulk=[guarded(n,g) for n,g in cases],
                          set_cover=examples),
                     sort_keys=True))
