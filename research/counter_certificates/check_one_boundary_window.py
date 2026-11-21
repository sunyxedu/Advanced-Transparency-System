"""Exercise long original ranges and both ends of the single-anchor source check."""

from hashlib import sha256
import json
from random import Random

from causal_graph_cells import Rules
from causal_graph_log import Archive as Graph, checkpoint, read as graph_read
import checkpoint_manifest as manifest
from check_causal_graph_log import reject
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import one_boundary_window as one
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
import single_row_history as log
from versioned_slot_log import SourceFrame


def check():
    rng = Random(49817)
    name = b'long.example'
    labels = [[name, name, f'new{i}.example'.encode()] if i % 11 == 0 else
              ([] if i % 9 == 0 else ([b'other'] if i % 7 == 0 else [name])) for i in range(165)]
    raw = [sha256(bytes([i])).digest() + i.to_bytes(2,'big') for i in range(len(labels))]
    tree = Directory(TreeHash,True)
    for record in raw:
        tree.append_leaf(TreeHash.leaf(record))
    policy, boot, source = (sha256(s).digest() for s in (b'policy',b'boot',b'source'))
    p = log.Profile(b'one-boundary',policy,boot,source,256,8,3)
    gp = Rules(b'one-boundary',policy,boot,source,9)
    native, g = log.Archive(p,tree,[],indexed_discovery=True), Graph(gp,tree,[])
    cuts = [1,7,31,64,107,165]
    before, start = boot, 0
    for end in cuts:
        src, _ = manifest.make(policy,start,raw[start:end],labels[start:end],tree_catalogue=True)
        after = sha256(before+bytes([end])).digest()
        frame = SourceFrame(before,after,src.statement())
        for a in (native,g):
            a.records.extend(raw[start:end])
        native.append(frame,labels[start:end],joint=True)
        g.append(frame,labels[start:end])
        before, start = after,end
    cases = largest = 0
    roles = set()
    for i,cut in enumerate(native.cuts):
        end = cut.state.size
        tests = [(0,end),(0,max(0,end-4)),(end,end)]
        tests += [tuple(sorted((rng.randrange(end+1),rng.randrange(end+1)))) for _ in range(55)]
        for lo, hi in tests:
            raw_root, link = tree.at(hi).root,consistency_path(tree.at(end),hi)
            for query in [name,b'other',b'unknown',b'new0.example']:
                answer = tuple((j,raw[j]) for j in range(lo,hi) if query in labels[j])
                for latest in (False,True):
                    want = answer[-1:] if latest else answer
                    native_proof = native.query(cut,query,lo,hi,latest,single=True)
                    assert log.read(p,cut,hi,raw_root,link,query,lo,hi,latest,native_proof) == want
                    packet = g.query(i,query,lo,hi,latest,single=True)
                    assert graph_read(gp,g.graph.root,g.stamps[i],hi,raw_root,link,query,lo,hi,latest,packet,
                                      issued=checkpoint(gp,i,g.cuts[i])) == want
                    roles.add(caps.decode(native_proof)[2]); largest = max(largest,len(want)); cases += 1
    cut = native.cuts[-1]
    key = route(name)
    pos = native.positions[key]
    lo, hi = pos[9], pos[79]
    link, root = consistency_path(tree.at(cut.state.size),hi),tree.at(hi).root
    original = native.query(cut,name,lo,hi,False,single=True)
    check_wire = lambda msg: log.read(p,cut,hi,root,link,name,lo,hi,False,caps.encode(msg))
    fields = caps.decode(original)
    assert fields[2] == one.SUCCESSOR
    # Give the true predecessor link of a shortened suffix. Its actual position is inside the window.
    first = native.rows[native.rank_rows[key][9]]
    predecessor = native.rows[native.rank_rows[key][8]]
    altered = caps.decode(original)
    altered[3], altered[4] = [first.last,first.leaf,predecessor.chain],altered[4][1:]
    reject(lambda: check_wire(altered))
    altered[3][0] = lo-1
    reject(lambda: check_wire(altered))
    for change in ('missing-last','different-left-leaf','different-raw','wrong-role','different-anchor'):
        v = caps.decode(original)
        if change == 'missing-last': v[4].pop()
        elif change == 'different-left-leaf': v[3][1] = bytes(32)
        elif change == 'different-raw': v[4][0][1] += b'!'
        elif change == 'wrong-role': v[2] = one.LIVE
        else: v[1] = native.opening(cut.state,native.rank_rows[key][80])
        reject(lambda: check_wire(v))
    assert roles == {one.GAP,one.LIVE,one.SUCCESSOR} and largest > 100
    return dict(queries_per_format=cases, original_records=len(raw), rows=len(native.rows), largest_output=largest,
                distinct_roles=len(roles), rejected_modified_windows=7)


if __name__ == '__main__':
    print(json.dumps(check()))
