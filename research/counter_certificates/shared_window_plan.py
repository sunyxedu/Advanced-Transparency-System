"""Select genuine complete or last-only observations that together answer many original windows."""

from bisect import bisect_left
from collections import defaultdict

import external_prefix_caps as caps
from packed_digit_runs import require
from shared_window_service import merged, release


def monetary_form(value, dictionary):
    if type(value) is list:
        return [monetary_form(v,dictionary) for v in value]
    if type(value) is bytes and value in dictionary:
        return -1-dictionary[value]
    return value


def cells(prover, key, requests):
    demands = []
    for lo,hi,latest in requests:
        if lo < hi:
            found = prover.hits(key,lo,hi,True) if latest else []
            demands.append((found[0] if found else lo,hi))
    spans = merged(demands)
    if not spans:
        return []
    # Each known run of consecutive occurrences is handled as one ordered run; existing raw releases
    # and run edges also allow different native issuances to serve adjoining pieces.
    breaks = {release(prover.kind,v)[0] for v in prover.views}
    positions = prover.positions[key]
    for i,p in enumerate(positions):
        if i == 0 or p != positions[i-1]+1:
            breaks.add(p)
        if i+1 == len(positions) or positions[i+1] != p+1:
            breaks.add(p+1)
    edges = sorted(breaks)
    result = []
    for a,b in spans:
        splits = [a] + edges[bisect_left(edges,a+1):bisect_left(edges,b)] + [b]
        result.extend(zip(splits,splits[1:]))
    return result


def choices(prover, key, lo, hi):
    positions = prover.positions[key]
    right = bisect_left(positions,hi)
    possible_last = right == 0 or positions[right-1] <= lo
    for i,view in enumerate(prover.views):
        if release(prover.kind,view)[0] < hi:
            continue
        yield prover.band(i,key,lo,hi,False)
        if possible_last:
            for a in sorted({0,lo}):
                yield prover.band(i,key,a,hi,True)


def plan(prover, requests):
    """Return several actual plans; the session encoder applies global sharing to each complete alternative."""
    by_key = defaultdict(set)
    mandatory = set()
    for q in requests:
        _,_,_,key,lo,hi,latest,_ = q
        by_key[key].add((lo,hi,latest))
        mandatory.update(prover.hits(key,lo,hi,latest))
    values = {}
    for p in sorted(mandatory):
        row = prover.records[p]
        values.setdefault(row,len(values))
    result = {s:{} for s in ("full-key","one-hull","tight-cover","literal-dp","payload-dp")}
    evaluations = 0
    for key, jobs in by_key.items():
        intervals = cells(prover,key,jobs)
        if not intervals:
            continue
        prices = {}
        def candidates(a,b):
            nonlocal evaluations
            if (a,b) not in prices:
                options = []
                for cert in choices(prover,key,a,b):
                    plain = len(caps.encode(cert))
                    indirect = len(caps.encode(monetary_form(cert,values)))
                    options.append((plain,indirect,cert))
                    evaluations += 1
                require(options,"no certified issuer covers a required window")
                prices[a,b] = (min(options,key=lambda q:(q[0],q[1])),min(options,key=lambda q:(q[1],q[0])))
            return prices[a,b]
        terminal = len(prover.views)-1
        end = release(prover.kind,prover.views[terminal])[0]
        result["full-key"][key] = [prover.band(terminal,key,0,end,False)]
        narrow = []
        for a,b in merged(intervals):
            options = [prover.band(i,key,a,b,False) for i,v in enumerate(prover.views)
                       if release(prover.kind,v)[0]>=b]
            narrow.append(min(options,key=lambda c:len(caps.encode(monetary_form(c,values)))))
        result["tight-cover"][key] = narrow
        result["one-hull"][key] = [candidates(intervals[0][0],intervals[-1][1])[0][2]]
        for cost_index,label in enumerate(("literal-dp","payload-dp")):
            costs, previous = [0], []
            for j,(_,b) in enumerate(intervals):
                cost,i,cert = min(
                    ((costs[i]+row[cost_index],i,row[2]) for i in range(j+1)
                     for row in (candidates(intervals[i][0],b)[cost_index],)),key=lambda x:x[:2])
                costs.append(cost)
                previous.append((i,cert))
            chosen,j = [],len(intervals)
            while j:
                i,cert = previous[j-1]
                chosen.append(cert)
                j = i
            result[label][key] = list(reversed(chosen))
    return result,evaluations
