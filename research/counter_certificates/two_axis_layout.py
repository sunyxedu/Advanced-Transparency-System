"""Optimize authenticated binary tests on literal key bits and their original hash bits."""

from bisect import bisect_left
from dataclasses import dataclass

from ct_semantic_index import key_bytes


def field(name, bits):
    """The first bits of the name, followed by zeros past its end."""
    octets = (bits + 7) // 8
    prefix = name[:octets]
    return (int.from_bytes(prefix, "big") << (8*(octets-len(prefix)))) >> (8*octets-bits)


def depths(values, indices):
    """Compressed binary prefix-tree depth of each indexed coordinate, including ties at a bucket."""
    order = sorted(indices, key=values.__getitem__)
    ordered = [values[i] for i in order]
    out = [0] * len(indices)
    pending = [(0,len(order),0)] if order else []
    while pending:
        lo, hi, depth = pending.pop()
        bit = (ordered[lo]^ordered[hi-1]).bit_length()-1
        if bit < 0:
            for i in order[lo:hi]:
                out[i]=depth
        else:
            cut=bisect_left(ordered, ((ordered[lo]>>bit)|1)<<bit,lo,hi)
            pending.extend(((lo,cut,depth+1),(cut,hi,depth+1)))
    return out


@dataclass(slots=True)
class Cell:
    count: int
    key: int = 0
    dates: int = 0
    birth: int = 0
    options: tuple = ()
    cost: int = 0
    height: int = 0
    min_height: int = 0
    choice: int = 0


@dataclass(slots=True)
class Result:
    tree: object
    cost: int
    height: int
    work: dict


class Training:
    """A fixed fit may switch axes at every internal fork. Axis 0 is literal and 1 is the routed hash."""

    def __init__(self,names,dates,bits,*,preinstalled=False):
        if type(bits) is not int or not 0<=bits<=8192 or names.keys()!=dates.keys():
            raise ValueError("invalid literal capacity or source fields")
        self.bits=bits
        self.cells=[]
        self.keys=sorted(names)
        n=len(self.keys)
        self.root=None
        self.hash_height=self.literal_height=0
        self.work=dict(keys=n,states=0,element_visits=0,candidate_memberships=0,pair_bound=0,transitions=0,cap_states=0)
        if not n:
            return
        if any(type(k) is not int or not 0<=k<1<<256 or not key_bytes(names[k]) or type(dates[k]) is not int
               or dates[k]<0 or not preinstalled and not dates[k] for k in self.keys):
            raise ValueError("invalid routed name, activity, or first birth")
        literal=[field(names[k],bits) for k in self.keys]
        hashes=self.keys
        x_order=sorted(range(n),key=lambda i:(literal[i],i))
        xrank=[0]*n
        for pos,i in enumerate(x_order):
            xrank[i]=pos
        dx,dy=depths(literal,range(n)),depths(hashes,range(n))
        self.work["pair_bound"]=sum((a+1)*(b+1) for a,b in zip(dx,dy))
        self.hash_height=max(dy)
        self.literal_height=max(dx)
        locations={}
        pending=[]
        levels=[[] for _ in range(n+1)]

        def intern(items):
            self.work["candidate_memberships"]+=len(items)
            low,high=min(items),max(items)
            box=(xrank[items[0]],xrank[items[-1]],low,high)
            found=locations.get(box)
            if found is not None:
                return found
            index=len(self.cells)
            locations[box]=index
            cell=Cell(len(items))
            self.cells.append(cell)
            levels[len(items)].append(index)
            self.work["element_visits"]+=len(items)
            if len(items)==1:
                cell.key=hashes[low]
                cell.dates=dates[cell.key]
                cell.birth=0 if preinstalled else (cell.dates&-cell.dates).bit_length()-1
            else:
                pending.append((index,items,low,high))
            return index

        self.root=intern(x_order)
        while pending:
            cid,items,low,high=pending.pop()
            choices=[]
            xbit=(literal[items[0]]^literal[items[-1]]).bit_length()-1
            if xbit>=0:
                pivot=((literal[items[0]]>>xbit)|1)<<xbit
                split=bisect_left(items,pivot,key=literal.__getitem__)
                choices.append((0,bits-1-xbit,intern(items[:split]),intern(items[split:])))
            ybit=(hashes[low]^hashes[high]).bit_length()-1
            # Hash-rank separation preserves the literal ordering of both child lists.
            pivot=((hashes[low]>>ybit)|1)<<ybit
            a,b=[],[]
            for i in items:
                (a if hashes[i]<pivot else b).append(i)
            choices.append((1,255-ybit,intern(a),intern(b)))
            self.cells[cid].options=tuple(choices)
            self.work["transitions"]+=len(choices)
        self._price(levels)
        self.work["states"]=len(self.cells)
        if self.work["element_visits"]>self.work["pair_bound"]:
            raise ArithmeticError("state membership exceeded the global compressed prefix product")
        if self.work["candidate_memberships"]>n+2*self.work["element_visits"]:
            raise ArithmeticError("reconsidered more than two partitions per reached rectangle")

    def _price(self,levels):
        """Score cells by ascending member count, after the source-specific rectangle graph is constructed."""
        for layer in levels[2:]:
            for cid in layer:
                cell=self.cells[cid]
                options=cell.options
                a,b=(self.cells[i] for i in options[0][2:])
                cell.dates=a.dates|b.dates
                cell.birth=min(a.birth,b.birth)
                scored=[]
                heights=[]
                enriched=[]
                for i,(axis,bit,l,r) in enumerate(options):
                    a,b=self.cells[l],self.cells[r]
                    tariff=(cell.dates>>max(a.birth,b.birth)).bit_count()
                    enriched.append((axis,bit,l,r,tariff))
                    heights.append(1+max(a.min_height,b.min_height))
                    scored.append((tariff+a.cost+b.cost,1+max(a.height,b.height),1-axis,i))
                cell.cost,cell.height,_,cell.choice=min(scored)
                cell.min_height=min(heights)
                cell.options=tuple(enriched)

    def best(self,height=None):
        if height is not None and (type(height) is not int or height<0):
            raise ValueError("invalid maximum lookup height")
        if self.root is None:
            return Result(None,0,0,self.work.copy())
        root=self.cells[self.root]
        if height is not None and root.min_height>height:
            raise ValueError("no admissible layout fits the requested height")
        cap=root.height if height is None else min(height,root.height)
        bounded={}
        def available(cid,h):
            c=self.cells[cid]
            if h<c.min_height:
                return None
            if h>=c.height:
                return c.cost,c.height,c.choice
            return bounded[cid,h]
        if cap<root.height:
            todo=[(self.root,cap,False)]
            while todo:
                cid,h,finish=todo.pop()
                c=self.cells[cid]
                if (cid,h) in bounded or h>=c.height or h<c.min_height:
                    continue
                if not finish:
                    todo.append((cid,h,True))
                    for _,_,left,right,_ in c.options:
                        if max(self.cells[left].min_height,self.cells[right].min_height)<h:
                            todo.extend(((left,h-1,False),(right,h-1,False)))
                    continue
                plans=[]
                for i,(axis,_,left,right,price) in enumerate(c.options):
                    if max(self.cells[left].min_height,self.cells[right].min_height)>=h:
                        continue
                    a,b=available(left,h-1),available(right,h-1)
                    plans.append((price+a[0]+b[0],1+max(a[1],b[1]),1-axis,i))
                cost,depth,_,choice=min(plans)
                bounded[cid,h]=(cost,depth,choice)
        cost,depth,_=available(self.root,cap)
        built={}
        todo=[(self.root,cap,False)]
        while todo:
            cid,h,finish=todo.pop()
            c=self.cells[cid]
            if c.count==1:
                built[cid]=c.key
                continue
            axis,bit,left,right,_=c.options[available(cid,h)[2]]
            if finish:
                built[cid]=(axis,bit,built.pop(left),built.pop(right))
            else:
                todo.extend(((cid,h,True),(right,h-1,False),(left,h-1,False)))
        return Result(built[self.root],cost,depth,dict(self.work,cap_states=len(bounded)))

    def round_robin(self,first_axis):
        """Binary first-discriminating-bit analogue of alternating discriminative bytes in RCAS."""
        if type(first_axis) is not int or first_axis not in (0,1):
            raise ValueError("unknown first axis")
        if self.root is None:
            return Result(None,0,0,self.work.copy())
        built={}
        cost=height=0
        tasks=[(self.root,first_axis,0,False)]
        while tasks:
            cid,preferred,depth,finish=tasks.pop()
            cell=self.cells[cid]
            if cell.count==1:
                built[cid]=cell.key
                height=max(height,depth)
                continue
            choice=next((v for v in cell.options if v[0]==preferred),cell.options[0])
            axis,bit,left,right,price=choice
            if finish:
                built[cid]=(axis,bit,built.pop(left),built.pop(right))
            else:
                cost+=price
                tasks.extend(((cid,preferred,depth,True),(right,1-axis,depth+1,False),(left,1-axis,depth+1,False)))
        return Result(built[self.root],cost,height,self.work.copy())
