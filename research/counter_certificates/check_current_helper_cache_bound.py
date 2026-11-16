#!/usr/bin/env python3
"""Exact literal-current-cache bound, with explicit nonuniform-scan exclusions.

This checks a scoped operation-count inequality. It is neither a general
memory-checking lower bound nor a transparency implementation or benchmark.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path


def path_costs(leaves, selected):
    """Walk actual heap ancestry, independently of the class-count argument."""
    costs, owners = [], []
    for slot in range(leaves):
        node, steps = leaves+slot, 0
        while node not in selected:
            node //= 2
            steps += 1
            if node == 0:
                return None
        costs.append(steps)
        owners.append(node)
    return costs, owners


def exhaustive(height, counts):
    leaves, best = 1 << height, {}
    for mask in range(1, 1 << (2*leaves-1)):
        selected = {node for node in range(1,2*leaves) if mask & (1 << (node-1))}
        result = path_costs(leaves,selected)
        counts['enumerated_cache_subsets'] += 1
        if result is None:
            counts['uncovered_caches_excluded'] += 1
            continue
        costs, owners = result
        c, total = len(selected), sum(costs)
        # Exact, without floating logarithms: total/D >= log2(D/c).
        assert (1 << total)*c**leaves >= leaves**leaves
        classes = Counter(owners)
        assert sum(classes.values()) == leaves and len(classes) <= c
        class_product, capacity_product = 1,1
        for node, size in classes.items():
            capacity = 1 << (height-(node.bit_length()-1))
            assert 0 < size <= capacity
            class_product *= size**size
            capacity_product *= capacity**size
        assert capacity_product == 1 << total
        assert capacity_product >= class_product
        assert class_product*len(classes)**leaves >= leaves**leaves
        best[c] = min(best.get(c,total),total)
        counts['covered_caches_checked'] += 1
        counts['covered_without_global_root'] += 1 not in selected
        counts['nested_caches_checked'] += any(node//2 in selected for node in selected if node>1)
        counts['individual_leaf_paths'] += leaves
    for depth in range(height+1):
        selected = set(range(1 << depth,1 << (depth+1)))
        costs,_ = path_costs(leaves,selected)
        assert costs == [height-depth]*leaves
        assert best[len(selected)] == leaves*(height-depth)
        counts['balanced_layer_equalities'] += 1
    return {'leaves':leaves,'minimum_total_path_steps_by_exact_cache_count':best}


def scan(height):
    """Predictable fixed-tree scan: authenticate children once, keep a frontier."""
    leaves = 1 << height
    values = [b'nondefault leaf '+i.to_bytes(4,'big') for i in range(leaves)]
    hashes = [b'']*(2*leaves)
    for i,value in enumerate(values):
        hashes[leaves+i] = sha256(b'L'+value).digest()
    for node in range(leaves-1,0,-1):
        hashes[node] = sha256(b'N'+hashes[2*node]+hashes[2*node+1]).digest()
    stack, answer, work, peak = [(1,hashes[1])],[],0,1
    while stack:
        node, trusted = stack.pop()
        if node>=leaves:
            value = values[node-leaves]
            assert sha256(b'L'+value).digest() == trusted
            answer.append(node-leaves)
        else:
            left,right = hashes[2*node],hashes[2*node+1]
            assert sha256(b'N'+left+right).digest() == trusted
            stack.extend(((2*node+1,right),(2*node,left)))
        work += 1
        # Retain the global root as well, even after its expansion.
        peak = max(peak,len({1}|{item[0] for item in stack}))
    assert answer == list(range(leaves))
    assert work == 2*leaves-1 and peak <= height+2
    return {'leaves':leaves,'verification_hashes':work,'peak_trusted_roots':peak,
            'scope':'known order, immutable tree; no arbitrary interleaved writes'}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    counts=Counter()
    cases=[exhaustive(height,counts) for height in range(4)]
    costs,_=path_costs(8,{1,8})
    assert costs[0] == 0 and sum(costs) == 21
    hot={'leaves':8,'cache_nodes':[1,8],'repeated_hot_leaf':0,'hot_path_steps':0,
         'uniform_total_path_steps':sum(costs),
         'scope':'uniform-average bound is not an average bound for every trace'}
    scans=[scan(height) for height in range(1,11)]
    assert counts['covered_without_global_root'] and counts['nested_caches_checked']
    result={'passed':True,'kind':'literal current-cache arithmetic, not timing/security/optimality',
            'counts':dict(counts),'exhaustive':cases,'hot_leaf_exclusion':hot,'scan_exclusions':scans}
    text=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if args.output:args.output.write_text(text)
    print(text,end='')


if __name__=='__main__':main()
