"""Prepare literal rolling prefixes for an unknown next batch of changed native child digests."""

from bisect import bisect_right
from hashlib import sha256
from itertools import combinations
from math import comb
from struct import pack

from packed_digit_runs import require


def lower_bounds(width, changes, residual):
    total = comb(width,changes)
    def needed(available):
        cover = comb(available,changes)
        return (total+cover-1)//cover
    return sum(needed(k) for k in range(residual,width)), needed(residual)


def single_optimum(width,residual):
    """Minimum literal prefix extensions for any unknown singleton and an online tail of length q."""
    require(1<=residual<=width,'invalid singleton tail')
    level=((width+residual-1)//residual-1).bit_length()
    return (level+1)*width-(1<<level)*residual


def single_depth_optimum(width,tail,weights):
    """Optimize a nonnegative cost at every depth of the prepared trie; return cost and group splits."""
    require(len(weights)==width-tail and 1<=tail<=width and all(w>=0 for w in weights),
            'invalid singleton prefix tariffs')
    cumulative=[0]
    for w in weights:
        cumulative.append(w+cumulative[-1])
    costs=[0]*(width+1)
    splits=[None]*(width+1)
    for m in range(tail+1,width+1):
        def branch(a):
            return costs[a]+cumulative[width-max(tail,a)]
        best,left=min((branch(a)+branch(m-a),a) for a in range(1,m//2+1))
        costs[m]=best-2*cumulative[width-m]
        splits[m]=left
    return costs[width],splits


class Recipe:
    def __init__(self,width,changes,residual):
        require(1 <= changes <= residual <= width < 2**32,'invalid preparation size')
        self.width, self.changes, self.residual = width,changes,residual
        self.initial = sha256(b'WPstart1'+pack('>III',width,changes,residual)).digest()
        cells = [(0,width)]
        self.layers = [cells]
        self.parents = []
        self.children = []
        while max(b-a for a,b in cells) > residual//changes:
            fresh, parents, children = [],[],[]
            for j,(lo,hi) in enumerate(cells):
                mid = (lo+hi)//2
                bounds = [(lo,mid),(mid,hi)] if hi-lo>residual//changes else [(lo,hi)]
                children.append(tuple(range(len(fresh),len(fresh)+len(bounds))))
                fresh.extend(bounds)
                parents.extend([j]*len(bounds))
            cells = fresh
            self.layers.append(cells)
            self.parents.append(parents)
            self.children.append(children)
        self.starts = [lo for lo,_ in cells]
        self.tail = []
        if changes == 1:
            for terminal,(lo,hi) in enumerate(cells):
                spans=[(lo,hi)];index=terminal
                for level in reversed(range(len(self.parents))):
                    index=self.parents[level][index]
                    a,b=self.layers[level][index]
                    if b-a>residual:
                        left,right=(a,lo) if a<lo else (hi,b)
                        start=left+b-a-residual
                        if start<right:
                            spans.append((start,right))
                        break
                self.tail.append(sorted(spans))

    def selected(self,edits):
        require(len(edits)==self.changes and all(type(i) is int and 0<=i<self.width for i in edits)
                and tuple(edits)==tuple(sorted(set(edits))),'invalid ordered change set')
        return tuple(sorted({bisect_right(self.starts,i)-1 for i in edits}))

    def block(self,depth,parents,selected):
        for parent in parents:
            for child in self.children[depth][parent]:
                if child not in selected:
                    a,b = self.layers[depth+1][child]
                    if self.changes == 1:
                        lo,hi=self.layers[depth][parent]
                        b=min(b,a+max(0,hi-lo-self.residual))
                    yield from range(a,b)

    def remainder(self,selected,edits):
        changed=set(edits)
        spans=(self.tail[selected[0]] if self.changes==1 else
               [self.layers[-1][cell] for cell in selected])
        for a,b in spans:
            for i in range(a,b):
                if i not in changed:
                    yield i
        yield from edits

    def order(self,edits):
        selected=self.selected(edits)
        chain=[selected]
        for parents in reversed(self.parents):
            chain.append(tuple(sorted({parents[j] for j in chain[-1]})))
        chain.reverse()
        for level in range(len(self.parents)):
            yield from self.block(level,chain[level],chain[level+1])
        yield from self.remainder(selected,edits)

    def finish(self,state,edits):
        return sha256(b'WPfinal1'+self.initial+b''.join(pack('>I',i) for i in edits)+state).digest()


def absorb(state,slot,digest):
    require(len(digest)==32,'unexpected native child digest width')
    return sha256(b'WPentry1'+state+pack('>I',slot)+digest).digest()


class Prepared:
    """Carry one layer at a time. Only the last layer and the underlying input survive preparation."""
    def __init__(self,recipe,values):
        self.recipe = recipe
        self.values = tuple(values)
        require(len(values)==recipe.width and all(len(v)==32 for v in values),'invalid source children')
        previous = {(0,):recipe.initial}
        self.preparation = 0
        for level,cells in enumerate(recipe.layers[1:]):
            layer={}
            for size in range(1,min(recipe.changes,len(cells))+1):
                for selected in combinations(range(len(cells)),size):
                    if sum(cells[k][1]-cells[k][0] for k in selected)<recipe.changes:
                        continue
                    parents = tuple(sorted({recipe.parents[level][j] for j in selected}))
                    state = previous[parents]
                    for slot in recipe.block(level,parents,selected):
                        state = absorb(state,slot,values[slot])
                        self.preparation += 1
                    layer[selected] = state
            previous=layer
        self.states = previous

    def patch(self,updates):
        recipe=self.recipe
        changes=tuple(sorted(updates))
        selected=recipe.selected(changes)
        state=self.states[selected]
        steps=0
        for i in recipe.remainder(selected,changes):
            state=absorb(state,i,updates.get(i,self.values[i]))
            steps+=1
        require(steps<=recipe.residual,'excess online inputs')
        return recipe.finish(state,changes), steps

    def opening(self,updates,target):
        """Include a typed rolling digest before the target and its suffix of true children."""
        recipe=self.recipe
        changes=tuple(sorted(updates))
        selected=recipe.selected(changes)
        # A changed target lies in the last d entries and uses the prepared path.
        if target in updates:
            state=self.states[selected]
            slots=recipe.remainder(selected,changes)
        else:
            require(0<=target<recipe.width,'unknown target slot')
            state=recipe.initial
            slots=recipe.order(changes)
        for i in slots:
            if i==target:
                return state,tuple(updates.get(j,self.values[j]) for j in slots)
            state=absorb(state,i,updates.get(i,self.values[i]))
        raise ValueError('missing target slot')


def verify(recipe,root,changes,target,value,proof):
    recipe.selected(changes)
    prior,suffix=proof
    require(0<=target<recipe.width and len(prior)==32,'invalid opening')
    if target in changes:
        after=iter(changes[changes.index(target)+1:])
    else:
        after=recipe.order(changes)
        for slot in after:
            if slot==target:
                break
    state=absorb(prior,target,value)
    for i,v in zip(after,suffix,strict=True):
        state=absorb(state,i,v)
    require(recipe.finish(state,changes)==root,'incorrect patched native commitment')
