"""Certify exact old key windows by combining authenticated interval counts across original views."""

from bisect import bisect_left
from dataclasses import dataclass

import binary_historical_control as binary
import checkpoint_service as service
import compact_checkpoint_query as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import nested_postings as hist
from packed_digit_runs import require
from rank_envelope_batch import Demand
from rfc_catalog_query import verify_consistency, verify_inclusion
from vindex_history import digest, uint


def components(forward, backward):
    """Iterative Kosaraju decomposition; neither stack depends on Python's recursion limit."""
    n = len(forward)
    seen, order = bytearray(n), []
    for start in range(n):
        if seen[start]:
            continue
        seen[start] = 1
        stack = [(start,0)]
        while stack:
            v, i = stack[-1]
            if i == len(forward[v]):
                stack.pop()
                order.append(v)
            else:
                u = forward[v][i]
                stack[-1] = v,i+1
                if not seen[u]:
                    seen[u] = 1
                    stack.append((u,0))
    result = [-1]*n
    for start in reversed(order):
        if result[start] >= 0:
            continue
        result[start] = start
        stack = [start]
        while stack:
            for u in backward[stack.pop()]:
                if result[u] < 0:
                    result[u] = start
                    stack.append(u)
    return result


class Facts:
    def __init__(self, size):
        require(uint(size), "invalid original extent")
        self.size = size
        self.bounds = set()

    def add(self, lo, hi, least, most):
        require(all(uint(v) for v in (lo,hi,least,most)) and lo <= hi <= self.size
                and least <= most <= hi-lo, "invalid occurrence-count bound")
        self.bounds.add((lo,hi,least,most))

    def equal(self, lo, hi, value):
        self.add(lo,hi,value,value)

    def posting(self, root):
        root.encode()
        self.equal(root.first,root.last+1,root.count)
        self.equal(root.first,root.first+1,1)
        self.equal(root.last,root.last+1,1)

    def coordinates(self, runs):
        points = {0,self.size}
        for lo,hi,_,_ in self.bounds:
            points.update((lo,hi))
        for lo,hi,value in runs:
            require(uint(lo) and uint(hi) and uint(value) and lo < hi <= self.size and value in (0,hi-lo),
                    "invalid requested homogeneous run")
            points.update((lo,hi))
        return tuple(sorted(points))

    def solve(self, points, suggested=None):
        require(points and points[0]==0 and points[-1]==self.size and all(uint(z) for z in points)
                and all(a<b for a,b in zip(points,points[1:])), "invalid compressed rank coordinates")
        index = {z:i for i,z in enumerate(points)}
        require(all(lo in index and hi in index for lo,hi,_,_ in self.bounds), "missing rank-bound endpoint")
        edges = []
        for u,v in zip(points,points[1:]):
            edges.extend(((index[u],index[v],v-u),(index[v],index[u],0)))
        for lo,hi,least,most in self.bounds:
            edges.extend(((index[lo],index[hi],most),(index[hi],index[lo],-least)))
        if suggested is None:
            rank = [0]*len(points)
            for _ in points:
                changed = False
                for a,b,w in edges:
                    if rank[b] > rank[a]+w:
                        rank[b] = rank[a]+w
                        changed = True
                if not changed:
                    break
            else:
                raise ValueError("infeasible authenticated count bounds")
            rank = [v-rank[0] for v in rank]
        else:
            require(type(suggested) in (tuple,list) and len(suggested)==len(points)
                    and all(uint(v) for v in suggested) and suggested[0]==0, "invalid rank potential")
            rank = suggested
        forward, backward = ([[] for _ in points] for _ in range(2))
        for a,b,w in edges:
            slack = rank[a]+w-rank[b]
            require(slack>=0, "rank potential violates authenticated count bounds")
            if not slack:
                forward[a].append(b)
                backward[b].append(a)
        return rank, components(forward,backward)

    def check(self, runs, suggested=None):
        runs = tuple(runs)
        points = self.coordinates(runs)
        rank, part = self.solve(points,suggested)
        idx = {z:i for i,z in enumerate(points)}
        for lo,hi,value in runs:
            a,b=idx[lo],idx[hi]
            require(part[a]==part[b] and rank[b]-rank[a]==value, "undetermined or incorrect key window")
        return tuple(rank)


def demanded_runs(demand):
    out = []
    pos = demand.positions
    for lo,hi in zip(demand.windows.starts,demand.windows.ends,strict=True):
        i = bisect_left(pos,lo)
        cursor = lo
        while i<len(pos) and pos[i]<hi:
            first = pos[i]
            if cursor < first:
                out.append((cursor,first,0))
            cursor = first+1
            i += 1
            while i<len(pos) and pos[i]==cursor and cursor<hi:
                cursor += 1
                i += 1
            out.append((first,cursor,cursor-first))
        if cursor<hi:
            out.append((cursor,hi,0))
    return out


@dataclass(frozen=True)
class StatelessPolicy:
    """An optional locally installed verifier dependency, bound to the authenticated source's policy."""
    identifier: bytes
    map_record: object


def verify_bi(source, key, disclosures, requests, positions, originals, *, potential=None, policy=None, bridges=()):
    """Verify one key's complete/latest queries. The caller supplies its already verified original BI source."""
    p, final, _, _ = source
    n = final.state.size
    require(type(key) is bytes, "invalid queried key")
    positions,requests = tuple(positions),tuple(requests)
    facts, pins = Facts(n), {0:TreeHash.empty,n:final.state.raw}
    for issuance,path,splits in disclosures:
        state = binary.at(source,*issuance)
        require(pins.setdefault(state.size,state.raw)==state.raw, "conflicting original issue")
        roots = compact.directory_roots(service.profile(),4,route(key),state.mapping,path)
        facts.equal(0,state.size,sum(root.count for root in roots))
        todo = []
        previous = -1
        for j, root in enumerate(roots):
            require(previous < root.first <= root.last < state.size, "unordered original key history")
            previous = root.last
            todo.append((j,1,root))
        used = 0
        while todo:
            j,code,root = todo.pop()
            facts.posting(root)
            if (j,code) in splits:
                left,right = splits[j,code]
                require(hist.join(left,right)==root, "different historical posting branch")
                used += 1
                todo.extend(((j,2*code,left),(j,2*code+1,right)))
        require(used==len(splits), "unattached posting branch")
    for size,root,proof in bridges:
        verify_consistency(size,n,root,final.state.raw,tuple(proof))
        require(pins.setdefault(size,root)==root,"conflicting original prefix")
    rows = []
    for size,root,lo,hi,latest in requests:
        require(uint(size) and size in pins and digest(root) and pins[size]==root,"unverified query head")
        rows.append((size,lo,hi,latest))
    d = Demand(rows,positions,pins)
    payloads = {}
    require(policy is None or type(policy) is StatelessPolicy and policy.identifier==p.policy,
            "different original stateless policy")
    for position,raw,path in originals:
        require(type(raw) is bytes and position not in payloads, "duplicate or invalid original record")
        verify_inclusion(n,position,TreeHash.leaf(raw),final.state.raw,tuple(path))
        payloads[position] = raw
        if policy is not None:
            facts.equal(position,position+1,int(key in policy.map_record(raw)))
    require(all(z in payloads for z in positions), "unbound returned original body")
    ranks = facts.check(demanded_runs(d),potential)
    answers = []
    for _,_,lo,hi,latest in requests:
        a,b = bisect_left(positions,lo),bisect_left(positions,hi)
        if latest:
            a=max(a,b-1)
        answers.append(tuple((z,payloads[z]) for z in positions[a:b]))
    return tuple(answers),ranks
