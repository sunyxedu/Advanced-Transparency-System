"""Generate and independently certify ordered directories by recombining observed interval splits."""

from collections import Counter
from copy import copy
from random import Random
import subprocess

import compact_layout_menu as compact
import weighted_group_dictionary as keyed
import weighted_occurrence_profile as tariff


class Grammar:
    def __init__(self, cat, heights):
        n = len(heights)
        spans = [(i,i+1) for i in range(n)]
        observed = {}
        for left,right in cat.joins:
            lo,cut = spans[left]
            mid,hi = spans[right]
            assert cut == mid
            spans.append((lo,hi))
            observed.setdefault((lo,hi),set()).add(cut)
        ordered = spans[:n]+sorted(observed,key=lambda ab:(ab[1]-ab[0],ab))
        self.id = {ab:i for i,ab in enumerate(ordered)}
        self.rules = [[(self.id[lo,cut],self.id[cut,hi]) for cut in sorted(observed.get((lo,hi),()))]
                      for lo,hi in ordered]
        assert ordered[-1]==(0,n)
        self.heights = heights
        self.original_joins = list(cat.joins)
        self.joins = list(cat.joins)
        self.intern = {pair:n+i for i,pair in enumerate(self.joins)}
        self.levels = list(heights)
        for a,b in self.joins:
            self.levels.append(2+max(self.levels[a],self.levels[b]))

    def save(self,path,prices):
        with path.open('w') as f:
            print(len(self.rules),len(self.heights),len(prices)-1,2,file=f)
            for i,rules in enumerate(self.rules):
                print(self.heights[i] if not rules else -1,len(rules),*(v for pair in rules for v in pair),file=f)

    def build(self,overrides):
        n = len(self.heights)
        def visit(i):
            if i<n:
                return i
            a,b = self.rules[i][overrides.get(i,0)]
            pair = visit(a),visit(b)
            if pair not in self.intern:
                self.intern[pair] = n+len(self.joins)
                self.joins.append(pair)
                self.levels.append(2+max(self.levels[pair[0]],self.levels[pair[1]]))
            return self.intern[pair]
        return visit(len(self.rules)-1)

    def profile(self,root,nt):
        hist = Counter()
        pending = [root]
        n = len(self.heights)
        while pending:
            node = pending.pop()
            if node>=n:
                level = self.levels[node]
                hist[level]+=1
                hist[level-1]+=1
                pending.extend(self.joins[node-n])
        x = tariff.positive_parts(hist)
        return (x+[0]*nt)[:nt]


class Oracle:
    def __init__(self,grammar,prices,profiles,solver,rulefile):
        self.g, self.prices, self.profiles = grammar,prices,profiles
        grammar.save(rulefile,prices)
        self.proc = subprocess.Popen([str(solver),str(rulefile)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                     text=True,bufsize=1)
        self.good = {frozenset(j for j,(x,y) in enumerate(zip(p,prices,strict=True)) if x==y) for p in profiles.values()}
        self.bad = {}
        self.calls = self.witnesses = 0

    def ask(self,targets,*,emit=False):
        ts = frozenset(targets)
        if not emit:
            if any(ts<=xs for xs in self.good):
                return True
            if any(xs<=ts for xs in self.bad):
                return False
        target = sum(self.prices[j] for j in ts)
        self.proc.stdin.write(' '.join(map(str,[int(emit),target,len(ts),*sorted(ts)]))+'\n')
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError('interval optimizer stopped')
        value,*packed = map(int,line.split())
        self.calls += 1
        assert value>=target
        if value!=target:
            self.bad[ts]=value
            return False
        self.good.add(ts)
        if emit:
            assert len(packed)%2==0
            root = self.g.build(dict(zip(packed[::2],packed[1::2],strict=True)))
            if root not in self.profiles:
                self.profiles[root] = self.g.profile(root,len(self.prices))
            p = self.profiles[root]
            assert all(a>=b for a,b in zip(p,self.prices,strict=True)) and all(p[j]==self.prices[j] for j in ts)
            self.good.add(frozenset(j for j,v in enumerate(p) if v==self.prices[j]))
            self.witnesses += 1
        return True

    def close(self):
        self.proc.stdin.close()
        self.proc.stdout.close()
        if self.proc.wait()!=0:
            raise RuntimeError('interval optimizer failed')


def conflict_clique(edges):
    best=[]
    def grow(selected,possible):
        nonlocal best
        if len(selected)>len(best):
            best=selected
        for i,j in enumerate(possible):
            if len(selected)+len(possible)-i<=len(best):
                break
            grow([*selected,j],[v for v in possible[i+1:] if v in edges[j]])
    grow([],sorted(edges,key=lambda j:-len(edges[j])))
    return best


def color_targets(oracle,forced,active,limit):
    """Try complementary certified roots using pair conflicts and joint feasibility for each color."""
    targets=sorted(forced)
    edges={j:set() for j in targets}
    for i,j in enumerate(targets):
        for k in targets[:i]:
            if not oracle.ask({j,k}):
                edges[j].add(k)
                edges[k].add(j)
    rng=Random(12573)
    smallest_partition=len(targets)
    for attempt in range(32):
        if oracle.calls>=limit:
            break
        remaining=set(targets)
        groups=[]
        priority={j:rng.randrange(1<<30) for j in targets}
        while remaining:
            def difficulty(j):
                blocked=sum(bool(edges[j]&g) for g in groups)
                if attempt%3==0:
                    return blocked,len(edges[j]&remaining),priority[j]
                if attempt%3==1:
                    return len(edges[j]),blocked,priority[j]
                return blocked,priority[j],len(edges[j])
            j=max(remaining,key=difficulty)
            remaining.remove(j)
            choices=[g for g in groups if not edges[j]&g]
            choices.sort(key=lambda g:(-len(g), min(abs(j-k) for k in g)))
            for g in choices:
                if oracle.ask(g|{j}):
                    g.add(j)
                    break
            else:
                groups.append({j})
        smallest_partition=min(smallest_partition,len(groups))
        for g in sorted(groups,key=len,reverse=True):
            if oracle.calls>=limit:
                break
            for j in sorted(active,key=lambda j:(j in forced,min(abs(j-k) for k in g))):
                if j not in g and not (edges.get(j,set()) & g):
                    if oracle.ask(g|{j}):
                        g.add(j)
            if not any(all(p[j]==oracle.prices[j] for j in g) for p in oracle.profiles.values()):
                assert oracle.ask(g,emit=True)
    clique=conflict_clique(edges)
    gaps=[]
    for i,a in enumerate(clique):
        for b in clique[:i]:
            pair=frozenset((a,b))
            excess=oracle.bad[pair]-oracle.prices[a]-oracle.prices[b]
            assert excess>0
            gaps.append((a,b,excess))
    return dict(forced_thresholds=len(targets),pairwise_conflicts=sum(map(len,edges.values()))//2,
                best_feasible_forced_partition=smallest_partition,union_split_lower=len(clique),
                clique=clique,forced_batch_witnesses=[(j,forced[j]) for j in clique],
                pair_sum_gaps=gaps)


def compile_menu(original,heights,base,population,solver,rulefile,*,budget=1600):
    """Exact native tariff at every served k; the compact cover is optimized over verified generated candidates."""
    if not heights:
        assert population==0
        return original,dict(keys=0,population=0,original_roots=1,original_cover=1,final_roots=1,
                             final_new_roots=0,final_shared_joins=0,final_witness_bytes=len(original.witness()))
    grammar = Grammar(original,heights)
    prices = original.prices
    profiles = {i:grammar.profile(i,len(prices)) for i in original.ids}
    intervals = compact.active_ranges(base,prices,population)
    ends = sorted({1,population+1,*(z for lo,hi in intervals if lo<=hi for z in (lo,hi+1))})
    active = [j for j,(lo,hi) in enumerate(intervals) if lo<=hi]
    forced = {}
    for k in ends[:-1]:
        ts = [j for j in active if intervals[j][0]<=k<=intervals[j][1]]
        if len(ts)==1:
            forced.setdefault(ts[0],k)
    old,old_stats = compact.smallest(intervals,list(profiles.values()),prices,population)
    oracle = Oracle(grammar,prices,profiles,solver,rulefile)
    coloring = None
    try:
        if len(old)>1:
            owner_count={j:sum(p[j]==prices[j] for p in profiles.values()) for j in active}
            orders = [
                lambda seed,j:(abs(seed-j),owner_count[j],j),
                lambda seed,j:(owner_count[j], abs(seed-j),j),
                lambda seed,j:(-abs(seed-j),owner_count[j],j),
            ]
            for rule in orders:
                for seed in sorted(forced or active,key=lambda j:(owner_count[j],j)):
                    if oracle.calls>=budget:
                        break
                    selected={seed}
                    for j in sorted((t for t in active if t!=seed),key=lambda j:(j not in forced,rule(seed,j))):
                        if oracle.calls>=budget:
                            break
                        if oracle.ask(selected|{j}):
                            selected.add(j)
                    if not any(all(p[j]==prices[j] for j in selected) for p in profiles.values()):
                        assert oracle.ask(selected,emit=True)
                if oracle.calls>=budget:
                    break
            coloring=color_targets(oracle,forced,active,budget+1800)
    finally:
        oracle.close()
    roots=list(profiles)
    chosen,stats=compact.smallest(intervals,list(profiles.values()),prices,population)
    selected=[roots[i] for i in chosen]
    clone=copy(original)
    n=len(heights)
    keep=set(selected)
    for i in range(len(grammar.joins)-1,-1,-1):
        if n+i in keep:
            keep.update(grammar.joins[i])
    mapped={i:i for i in range(n)}
    joins=[]
    for i,(a,b) in enumerate(grammar.joins,n):
        if i in keep:
            mapped[i]=n+len(joins)
            joins.append((mapped[a],mapped[b]))
    clone.joins=joins
    clone.ids=[mapped[x] for x in selected]
    clone.nodes=list(original.nodes[:n])
    for a,b in joins:
        clone.nodes.append(keyed.join(clone.nodes[a],clone.nodes[b]))
    clone.tiers=[next((i for i,x in enumerate(selected) if profiles[x][j]==prices[j]),None)
                 for j in range(len(prices))]
    clone.choices=[(lo,hi,clone.tiers[t]) for t,(lo,hi) in enumerate(intervals)
                   if lo<=hi and clone.tiers[t] is not None]
    clone.cover_stats = stats
    clone._catalogue()
    details=dict(keys=n,population=population,original_roots=len(original.ids),original_cover=len(old),
                 old_cover_nodes=old_stats['search_nodes'],intervals=len(grammar.rules),
                 unique_observed_splits=sum(map(len,grammar.rules)),ambiguous_intervals=sum(len(r)>1 for r in grammar.rules),
                 forced_conflict_graph_and_feasible_coloring=coloring,
                 primary_optimization_calls=oracle.calls,returned_witnesses=oracle.witnesses,
                 candidate_roots=len(profiles),synthesized_roots=len(profiles)-len(original.ids),
                 final_roots=len(selected),final_new_roots=sum(x not in original.ids for x in selected),
                 original_shared_joins=len(original.joins),final_shared_joins=len(joins),
                 final_witness_bytes=len(clone.witness()),cover_stats=stats,
                 catalogue_root=clone.tree.root().hex(),
                 original_root_indices=[original.ids.index(i) if i in original.ids else None for i in selected])
    return clone,details
