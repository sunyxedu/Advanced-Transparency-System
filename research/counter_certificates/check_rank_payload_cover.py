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


def build_fixture(vertices, edges):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    m = len(edges)
    vertex = tuple(f"v{i:04x}".encode() for i in range(vertices))
    requester = tuple(f"z{i:04x}".encode() for i in range(m))
    positions = [16*(i+1)+1 for i in range(m)]
    labels = {p:sorted((vertex[u],vertex[v],requester[e])) for e,(p,(u,v)) in enumerate(zip(positions,edges,strict=True))}
    next_pos = 16*(m+1)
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
    tree = Directory(TreeHash, True)
    for item in raw:
        tree.append_leaf(TreeHash.leaf(item))
    sk = Ed25519PrivateKey.from_private_bytes(sha256(b"public local-test signing key").digest())
    pins = {}
    for size in (t,n):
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
    for end in (t,n):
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
    assert arch.states[1].state.mapping != arch.states[2].state.mapping
    source = p, arch.states[-1], n, pins[n]
    for i in (1,2):
        assert binary.at(source,*arch.issuance(i)) == arch.states[i].state
    queries = {key:[(t,0,1,False)] for key in vertex}
    queries.update({key:[(t,p,p+1,False)] for key,p in zip(requester,positions,strict=True)})
    claim = {key:() for key in vertex} | {key:(pos,) for key,pos in zip(requester,positions,strict=True)}
    refs = directory_read(arch.states[-1].state.mapping,queries,directory(arch,queries))
    nodes = {key:(arch.base.index.ends[route(key)].top.history,) for key in queries}
    assert all(tuple(node.ref for node in forest) == refs[key] for key,forest in nodes.items())
    assert all(forest[0].ref.count == 4 and tuple(c.ref.count for c in forest[0].children) == (2,2)
               for forest in nodes.values())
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


if __name__ == "__main__":
    fixture = (check(4,list(combinations(range(4),2))),
               check(6,[(i,j) for i in range(3) for j in range(3,6)]),
               check(6,[(0,1),(1,2),(0,2),(3,4),(4,5),(3,5),(0,3),(1,4),(2,5)]))
    print(json.dumps(fixture,sort_keys=True))
