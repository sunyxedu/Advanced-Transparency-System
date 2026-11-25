"""Minimize total native connector work over two ordered issuances when the next key set is known."""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass

from catalog_splice_height import endpoint
from issued_catalog_splice import multiway
from ordered_catalog_splice import assemble, coarsest, parent, splice
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Option:
    first_clean: bool
    last_clean: bool
    units: int
    early_splits: int
    piece: object
    before: object = None
    after: object = None


def offer(states,z):
    key = z.first_clean,z.last_clean
    old = states.get(key)
    if old is None or (z.units,z.early_splits) < (old.units,old.early_splits):
        states[key] = z


def crossing(lo,hi,points):
    return bisect_right(points,lo) < bisect_left(points,hi)


def combine(left,right,separated,source_split):
    out = {}
    for a in left.values():
        for b in right.values():
            fused = a.last_clean and b.first_clean and not separated
            offer(out,Option(a.first_clean,b.last_clean,a.units+b.units-int(fused),
                             a.early_splits+b.early_splits+int(source_split),None,a,b))
    return out


def refine(first,cut):
    """A clean run fuses with its neighbors through a gap containing no next-issuance coordinate."""
    decisions = {}
    prev = None
    prefixes = None
    for side,root in first:
        stack = [(root,False)]
        while stack:
            v,closed = stack.pop()
            clean = not cut(v.head.lo,v.head.hi)
            if not clean and not closed:
                require(v.left is not None and v.right is not None, 'need children for an old interior split')
                stack.extend(((v,True),(v.right,False),(v.left,False)))
                continue
            states = {}
            offer(states,Option(clean,clean,1,0,(side,v)))
            if not clean:
                a,b = v.left,v.right
                extra = combine(decisions.pop(a),decisions.pop(b),cut(a.head.hi,b.head.lo),True)
                for z in extra.values():
                    offer(states,z)
            decisions[v] = states
        local = decisions.pop(root)
        prefixes = local if prev is None else combine(prefixes,local,cut(prev,root.head.lo),False)
        prev = root.head.hi
    best = min(prefixes.values(),key=lambda z:(z.units,z.early_splits))
    pieces = []
    todo = [best]
    while todo:
        z = todo.pop()
        if z.piece is not None:
            pieces.append(z.piece)
        else:
            todo.extend((z.after,z.before))
    return pieces,best.units


def units_for(chosen,cut):
    groups,run = [],[]
    previous = None
    for _,v in chosen:
        dirty = cut(v.head.lo,v.head.hi)
        if run and (dirty or cut(previous,v.head.lo)):
            groups.append(run)
            run = []
        if dirty:
            groups.append([v])
        else:
            run.append(v)
        previous = v.head.hi
    if run:
        groups.append(run)
    return groups


def layout(first,cut):
    chosen,units = refine(first,cut)
    groups = units_for(chosen,cut)
    top = [assemble(group) for group in groups]
    require(len(top) == units,'wrong number of protected sorted output spans')
    current = assemble(top)
    require(current.head.height <= (endpoint(first)-1).bit_length()+2,
            'two-stage projection exceeded its constant height overhead')
    return current,chosen,units


def plan(left,right,next_points):
    require(left is not None and right is not None and all(a < b for a,b in zip(next_points,next_points[1:])),
            'current operands or next sorted coordinates invalid')
    return layout(coarsest(left,right),lambda lo,hi:crossing(lo,hi,next_points))


def solve(left,right,next_root):
    require(all(v is not None for v in (left,right,next_root)),'expected three nonempty authenticated inputs')
    all_pieces = multiway([left,right,next_root],[])
    count = 0
    predecessors = {}
    for side,v in all_pieces:
        if side == 2:
            count += 1
        else:
            predecessors[v.head.lo] = predecessors[v.head.hi] = count
    def cut(lo,hi):
        return predecessors[hi] > predecessors[lo]
    current,one,units = layout(coarsest(left,right),cut)
    final,two = splice(current,next_root)
    forced = len(all_pieces)-3
    actual = len(one)+len(two)-2
    require(actual == forced+units+1, 'unaccounted origin or intermediate connectors')
    return current,final,one,two,dict(total_joins=actual,unavoidable_original_splits=forced,
                                      intermediate_units=units,first_pieces=len(one),next_pieces=len(two),
                                      run_lengths=[len(group) for group in units_for(one,cut)])


def causal(left,right):
    """No future inputs. Make adjacent pairs siblings before joining their roots alphabetically."""
    first = coarsest(left,right)
    require(first,'empty causal ordered merge')
    atoms = [v for _,v in first]
    pairs = [parent(a,b) for a,b in zip(atoms[::2],atoms[1::2])]
    if len(atoms)%2:
        pairs.append(atoms[-1])
    root = assemble(pairs)
    require(root.head.height <= (endpoint(first)-1).bit_length()+1,'wrong causal height bound')
    return root,first
