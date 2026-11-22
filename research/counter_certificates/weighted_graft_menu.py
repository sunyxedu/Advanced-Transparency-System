"""Exact all-cardinality menus for alphabetic trees whose outer forks have a fixed integer tariff."""

from dataclasses import dataclass

from alphabetic_group_history import History
from packed_digit_runs import require


def step(width):
    # Each triple f=(w,a,c) denotes x -> w*floor((x+a)/w)+c.
    return width,width-1,width


def compose(left,right):
    """Apply the earlier left sequence followed by right, in chronological key order."""
    w,a,c=left
    v,d,e=right
    if w>=v:
        return w,a,((c+d)//v)*v+e
    t=a+((c+d)//w)*w
    return v,t%v,e+(t//v)*v


class Window:
    """A queue of aligned placement functions with their cumulative ordered products."""
    def __init__(self):
        self.front=[]
        self.back=[]
        self.start=0

    def push(self,value):
        aggregate=compose(self.back[-1][1],value) if self.back else value
        self.back.append((value,aggregate))

    def pop(self):
        if not self.front:
            while self.back:
                x,_=self.back.pop()
                aggregate=compose(x,self.front[-1]) if self.front else x
                self.front.append(aggregate)
        self.front.pop()
        self.start+=1

    def extent(self):
        if self.front and self.back:
            return compose(self.front[-1],self.back[-1][1])[2]
        if self.front:
            return self.front[-1][2]
        return self.back[-1][1][2] if self.back else 0


@dataclass(frozen=True,slots=True,eq=False)
class Shape:
    start:int
    stop:int
    height:int
    children:tuple=()


def slot_height(height,threshold,cost):
    # An interval must fit in 2^floor(threshold/cost) virtual cells.
    return (height+cost-1-threshold%cost)//cost


def tree_for_threshold(heights,threshold,cost=2):
    """Minimize external positive-part marginal cost at the chosen integer threshold."""
    require(type(cost) is int and cost>=1 and type(threshold) is int and threshold>=0
            and all(type(h) is int and h>=0 for h in heights),"invalid native fork heights")
    if not heights:
        return None,0
    windows=[Window() for _ in range(cost)]
    prices=[-cost]
    prev=[None]
    for end,h in enumerate(heights,1):
        best=prices[-1]+cost
        choice=end-1,None
        for delta,window in enumerate(windows):
            t=threshold+delta
            cap=1<<(t//cost)
            window.push(step(1<<slot_height(h,t,cost)))
            while window.extent()>cap:
                window.pop()
            start=window.start
            if start<end:
                candidate=prices[start]+cost+delta
                if candidate<best or candidate==best and start<choice[0]:
                    best,choice=candidate,(start,t)
        prices.append(best)
        prev.append(choice)
    def join(a,b):
        return Shape(a.start,b.stop,max(a.height,b.height)+cost,(a,b))
    pieces=[]
    end=len(heights)
    while end:
        start,t=prev[end]
        if end-start==1:
            root=Shape(start,end,heights[start])
        else:
            group=History(join)
            for i in range(start,end):
                group.append(Shape(i,i+1,heights[i]),slot_height(heights[i],t,cost))
            root=group.root()
            assert root.height<=t
        pieces.append(root)
        end=start
    combined=History(join)
    for tree in reversed(pieces):
        combined.append(tree,(tree.height+cost-1)//cost)
    return combined.root(),prices[-1]


def thresholds(heights,cost=2):
    if not heights:
        return
    virt=History(lambda a,b:max(a,b)+cost)
    for h in heights:
        virt.append(h,(h+cost-1)//cost)
    for t in range(virt.root()+1):
        yield tree_for_threshold(heights,t,cost)


def fixed_menu(heights,cost=2):
    """Return sufficient roots and the lower profile, even without knowing the future query batch."""
    if not heights:
        return (),()
    return tuple(zip(*thresholds(heights,cost),strict=True))


def excess(tree,threshold,cost=2):
    total=0
    todo=[tree] if tree is not None else []
    while todo:
        node=todo.pop()
        if node.children:
            total+=min(cost,max(0,node.height-threshold))
            todo.extend(node.children)
    return total
