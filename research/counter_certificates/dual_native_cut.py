"""Price shared expansions of two immutable proof trees and select their question assignments."""

from dataclasses import dataclass

from packed_digit_runs import require
from rank_integer_flow import SparseClosure


@dataclass(slots=True)
class Expr:
    opaque: bytes | None
    prefix: bytes | None
    children: tuple
    parent: int | None
    closed: int
    expand_cost: int | None


class Expressions:
    def __init__(self):
        self.nodes=[]

    def add(self, opaque, prefix=None, children=()):
        children=tuple(children)
        expanded=None if prefix is None else len(prefix)+sum(self.nodes[i].closed for i in children)
        choices=[k for k in (expanded,None if opaque is None else len(opaque)) if k is not None]
        require(choices and (prefix is not None or not children),'unencodable native term')
        index=len(self.nodes)
        for child in children:
            require(self.nodes[child].parent is None,'native expression is shared across distinct parents')
            self.nodes[child].parent=index
        self.nodes.append(Expr(opaque,prefix,children,None,min(choices),expanded))
        return index

    def ancestors(self, seeds):
        result=set()
        for i in seeds:
            while i is not None and i not in result:
                result.add(i)
                i=self.nodes[i].parent
        return result

    def fee(self, root, forced):
        return self.nodes[root].closed+sum(self.nodes[i].expand_cost-self.nodes[i].closed for i in forced)

    def emit(self, root, forced):
        out=bytearray()
        stack=[root]
        while stack:
            i=stack.pop()
            v=self.nodes[i]
            if i not in forced and v.opaque is not None and len(v.opaque)==v.closed:
                out.extend(v.opaque)
            else:
                require(v.prefix is not None,'missing raw body required to expand a native leaf')
                out.extend(v.prefix)
                stack.extend(reversed(v.children))
        require(len(out)==self.fee(root,forced),'native term prices differ from their packet')
        return bytes(out)


def flow_schedule(n, left, right, fees):
    """A separate minimum-cut oracle, encoding interval supports with a balanced tree over batch positions."""
    if not n:
        return 0,[]
    graph=SparseClosure()
    constant=sum(b for _,b in fees)
    q=[graph.node(a-b) for a,b in fees]
    width=1<<(n-1).bit_length()
    for side,terms in enumerate((left,right)):
        tree=[None]*(2*width)
        tree[width:width+n]=q
        def imply(a,b):
            graph.arcs.append((b,a) if side else (a,b))
        for i in reversed(range(1,width)):
            kids=[v for v in tree[2*i:2*i+2] if v is not None]
            if len(kids)==2:
                tree[i]=graph.node(0)
                for v in kids:
                    imply(v,tree[i])
            elif kids:
                tree[i]=kids[0]
        for event in terms.values():
            node=graph.node(-event.weight if side else event.weight)
            if side:
                constant+=event.weight
            a=event.first+width
            b=event.last+1+width
            while a<b:
                if a&1:
                    imply(tree[a],node)
                    a+=1
                if b&1:
                    b-=1
                    imply(tree[b],node)
                a//=2
                b//=2
    cost,chosen=graph.solve(())
    return constant+cost,[0 if chosen[v] else 1 for v in q]
