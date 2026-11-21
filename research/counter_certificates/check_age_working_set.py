"""Count authenticated work on a legal dispersed-key stream and a matching hot-overlay control."""

import argparse
from copy import copy
from dataclasses import replace
from hashlib import sha256
import json
from math import log2

import age_hash_forest as forest
import age_row_log as age
import group_boundary_log as grouped_log
import compact_checkpoint_query as compact
from balance_radix import Head
import registered_rows
from binary_historical_control import Archive as Ordinary, read_best
from causal_graph_cells import Rules
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from joint_binary_map import JointDirectory
from nested_binary_control import head
from nested_postings import atom
from rank_page_cover import Directory
from single_posting_merkle import Branch, Path as MapPath, direction
from versioned_slot_log import SourceFrame


class Counter(forest.Suite):
    def __init__(self, scope):
        super().__init__(scope)
        self.calls = [0,0,0]

    def join(self, height, left, right):
        self.calls[0] += 1
        return super().join(height,left,right)

    def header(self, height, block, tail):
        self.calls[1] += 1
        return super().header(height,block,tail)

    def root(self, count, top):
        self.calls[2] += 1
        return super().root(count,top)


def forks(tree, targets):
    paths = set()
    for key in targets:
        node = tree.node
        while isinstance(node,Branch):
            paths.add(node.digest)
            node = node.right if direction(key,node.bit) else node.left
        assert node.key == key
    return paths


def age_nodes(chain):
    branches, links = set(),set()
    while isinstance(chain,forest.Link):
        links.add(chain.value)
        stack=[chain.block]
        while stack:
            node=stack.pop()
            if node.left is not None:
                branches.add(node.value)
                stack.extend((node.left,node.right))
        chain=chain.tail
    return branches,links


def latest_header(history,raw):
    value=TreeHash.leaf(raw)
    return Head(history.last,history.count,sha256(b'WShot001'+history.posting+value).digest())


def latest_packet(directory,k,history,data):
    path=directory.open(k)
    wire=caps.encode([history.last-1,data,history.count,history.posting,
                      b''.join(bytes([i])+d for i,d in path.siblings)])
    pos,raw,count,posting,branches=caps.decode(wire)
    native=latest_header(Head(pos+1,count,posting),raw)
    siblings=tuple((branches[i],branches[i+1:i+33]) for i in range(0,len(branches),33))
    assert MapPath(k,native,siblings).open(directory.root,k)==native
    return wire


def run(distinct, z, repetitions, *, grouped=False):
    assert distinct >= z*4 and z >= 2 and z.bit_count()==1 and repetitions >= 2
    keys = [f'issuer-{i:08d}.example'.encode() for i in range(distinct)]
    # Choose among registered keys. No chosen hash prefix is inverted.
    bins = {}
    for k in keys:
        bins.setdefault(route(k) >> (256-(z.bit_length()-1)),k)
    assert len(bins)==z
    hot = [bins[i] for i in range(z)]
    batches = [keys] + [hot]*repetitions
    names = [(k,) for batch in batches for k in batch]
    raw = [k[0]+b'\0'+i.to_bytes(8,'big') for i,k in enumerate(names)]
    tree = Directory(TreeHash,True)
    for row in raw:
        tree.append_leaf(TreeHash.leaf(row))
    h = lambda x: sha256(x).digest()
    raw_id, policy = h(b'field-reader'),h(b'opaque original 1-key schema')
    bits = (2*len(raw)+1).bit_length()
    trust = Trust('one-field-log',policy,h(b'MGstateless1'+raw_id),raw_id,bits,'00'*32,('00'*32,'00'*32,0))
    p = Rules(b'one-field-log',policy,trust.initial,raw_id,bits)
    candidate = grouped_log.Archive(p,tree,raw,joint_births=True) if grouped else age.Archive(p,tree,raw)
    ordinary = Ordinary(p,trust,tree,raw)
    counter = Counter(p.scope)
    candidate.store.suite = counter
    overlay = JointDirectory()
    dual_fixed,dual_shadow=JointDirectory(),JointDirectory()
    warm = None
    result = dict(fixed_native_forks=0, overlay_native_forks=0, age_builder_and_checker_hashes=0,
                  age_published_joins=0, age_published_links=0, age_native_batch_frontier_bytes=0,
                  latest_age_witness_bytes=0, latest_fixed_path_hashes=0)
    if grouped:
        result.update(latest_grouped_response_bytes=0,latest_fixed_response_bytes=0,latest_hot_overlay_response_bytes=0)
        result.update(latest_augmented_fixed_bytes=0,latest_augmented_overlay_bytes=0)
    start = 0
    hot_ids = [route(k) for k in hot]
    for block,batch in enumerate(batches):
        end = start+len(batch)
        m,_ = manifest.make(policy,start,raw[start:end],names[start:end])
        frame = SourceFrame(trust.initial,trust.initial,m.statement())
        counter.calls[:] = [0,0,0]
        if block:
            prior = forks(ordinary.base.index.joint,hot_ids)
            overlay_prior = forks(overlay,hot_ids) if block >= 2 else set()
            previous_branches, previous_links = age_nodes(candidate.store.head)
        issued = candidate.append(frame,names[start:end])
        calls = sum(counter.calls)
        proof = candidate.steps[-1][-1] if grouped else candidate.witnesses[-1][2]
        ordinary.append(frame,raw[start:end],names[start:end])
        if grouped:
            latest_changes={}
            for k,ref in m.rows:
                header=head(ordinary.base.index.ends[k].top.item)
                # Each synthetic source group has one true posting. Larger groups require a bound rightmost opening.
                assert ref==atom(header.last-1,TreeHash.leaf(raw[header.last-1]))
                latest_changes[k]=latest_header(header,raw[header.last-1])
            dual_fixed.put_batch(latest_changes)
            if block:dual_shadow.put_batch(latest_changes)
        if block:
            changes = {k:head(ordinary.base.index.ends[k].top.item) for k in hot_ids}
            overlay.put_batch(changes)
            after = forks(ordinary.base.index.joint,hot_ids)
            overlay_after = forks(overlay,hot_ids)
            assert len(prior)==len(after) and prior.isdisjoint(after)
            assert overlay_after.isdisjoint(overlay_prior)
            if block >= 2:
                assert len(overlay_after)==z-1
                result['fixed_native_forks'] += len(after)
                result['overlay_native_forks'] += len(overlay_after)
                result['age_builder_and_checker_hashes'] += calls
                branches, links = age_nodes(candidate.store.head)
                result['age_published_joins'] += len(branches-previous_branches)
                result['age_published_links'] += len(links-previous_links)
                result['age_native_batch_frontier_bytes'] += len(proof)
                if grouped:
                    source=(p,issued,None,None)
                    view=registered_rows.at(source,*candidate.issued(issued.index))
                    overlay_service=copy(ordinary.base)
                    overlay_service.state=replace(ordinary.base.state,mapping=overlay.root)
                    overlay_service.index=copy(ordinary.base.index)
                    overlay_service.index.joint=overlay
                for name,k in zip(hot,hot_ids,strict=True):
                    idx = candidate.live[k]
                    assert issued.cut.rows-1-idx < z
                    tag, path = candidate.store.open(idx)
                    forest_root=candidate.roots[-1][0] if grouped else issued.root
                    counter.open(forest_root,issued.cut.rows,idx,tag,path)
                    result['latest_age_witness_bytes'] += len(path)
                    ordinary_path = ordinary.base.index.joint.open(k)
                    assert ordinary_path.open(ordinary.base.state.mapping,k) == overlay.open(k).open(overlay.root,k)
                    result['latest_fixed_path_hashes'] += len(ordinary_path.siblings)
                    if grouped:
                        req=[issued.index,end,tree.at(end).root,name,start,end,True,issued.root]
                        packet=grouped_log.query(candidate,issued.index,end,name,start,end,True)
                        found=grouped_log.read(source,candidate.roots[-1],view,req,packet)
                        control=ordinary.best(issued.index,end,name,start,end,True)
                        map_state=ordinary.states[-1].state
                        original=read_best((p,ordinary.states[-1],None,None),issued.index,map_state,
                                            [*req[:-1],map_state.mapping],control)
                        shadow=compact.encode(overlay_service,end,name,start,end,True)
                        assert found==original==compact.read(overlay_service.p,4,overlay_service.state,end,
                                                            tree.at(end).root,name,start,end,True,shadow)
                        result['latest_grouped_response_bytes']+=len(packet)
                        result['latest_fixed_response_bytes']+=len(control)
                        result['latest_hot_overlay_response_bytes']+=len(shadow)
                        position,data=found[0]
                        assert position==changes[k].last-1
                        result['latest_augmented_fixed_bytes']+=len(latest_packet(dual_fixed,k,changes[k],data))
                        result['latest_augmented_overlay_bytes']+=len(latest_packet(dual_shadow,k,changes[k],data))
                for k in (route(keys[-1]),route(b'not-in-any-cold-or-hot-tier')):
                    value = overlay.open(k).open(overlay.root,k)
                    if value is None:
                        value = warm.open(k).open(warm.root,k)
                    assert value == ordinary.base.index.joint.open(k).open(ordinary.base.state.mapping,k)
        else:
            warm = copy(ordinary.base.index.joint)
        candidate.release_through(issued.index)
        start=end
    assert result['fixed_native_forks'] > result['overlay_native_forks']
    hot_names=set(hot)
    frequencies=[1+(repetitions if k in hot_names else 0) for k in keys]
    entropy=sum(n*log2(len(raw)/n) for n in frequencies)/len(raw)
    return dict(registered=distinct, hot=z, original_records=len(raw), measured_batches=repetitions-1,
                source_entropy_bits=entropy, **result)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--distinct',type=int,nargs='+',default=[256,1024,4096])
    cli.add_argument('--hot',type=int,default=8)
    cli.add_argument('--repetitions',type=int,default=24)
    cli.add_argument('--grouped',action='store_true')
    a=cli.parse_args()
    print(json.dumps([run(d,a.hot,a.repetitions,grouped=a.grouped) for d in a.distinct]))
