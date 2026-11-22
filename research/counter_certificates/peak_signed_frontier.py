"""Minimal direct shared native cells for prefix commitments, RFC heads and original record openings."""

from dataclasses import dataclass

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
from vindex_history import digest, uint


class Structure:
    def __init__(self,layout,size,intern):
        self.size=size
        self.root=layout.tree(size)
        self.composite={}
        def register(node):
            if node.left is None:
                return -node.size
            pair=register(node.left),register(node.right)
            shape=intern.setdefault(pair,len(intern)+1)
            self.composite[node.start,node.size]=shape
            return shape
        self.root_id=register(self.root) if self.root else 0

    def code(self,node):
        return -node.size if node.left is None else self.composite[node.start,node.size]


@dataclass(frozen=True,slots=True)
class Cell:
    node: object
    pin: int | None
    raw: bool


class Frontier:
    """Layouts/sizes and required positions are public. Any extra local raw bytes can reduce the digest wire."""
    def __init__(self,views,required=()):
        require(len(views)>=2 and all(uint(n) for _,n in views) and
                all(a<=b for (_,a),(_,b) in zip(views,views[1:])), 'invalid ordered original checkpoint sizes')
        self.required=tuple(required)
        require(all(uint(p) and p<views[-1][1] for p in self.required) and
                all(a<b for a,b in zip(self.required,self.required[1:])), 'invalid original record selection')
        shapes={}
        self.views=[Structure(layout,n,shapes) for layout,n in views]
        self.shape_ids=shapes
        newest=self.views[-1]
        known={(v.size,v.root_id):i for i,v in enumerate(self.views)}
        self.cells=[]
        cursor=0
        def visit(node):
            nonlocal cursor
            a,w=node.start,node.size
            end=a+w
            want=cursor<len(self.required) and self.required[cursor]<end
            if want and w==1:
                require(self.required[cursor]==a,'misaligned original opening')
                self.cells.append(Cell(node,None,True))
                cursor+=1
                return
            shape=newest.code(node)
            if not want and all(v.size<=a or v.size>=end and
                                (node.left is None or v.composite.get((a,w))==shape) for v in self.views):
                self.cells.append(Cell(node,known.get((w,shape)) if a==0 else None,False))
                return
            require(w>1,'inconsistent original layout boundary')
            left,right=node.children()
            visit(left)
            visit(right)
        if newest.root is not None:
            visit(newest.root)
        require(cursor==len(self.required),'missing original record claim')

    def _coverage(self,available):
        end=self.views[-1].size
        require(all(uint(p) and p<end for p in available) and all(p in available for p in self.required),
                'missing required original bytes or unknown position')
        runs={}
        for p in sorted(available,reverse=True):
            runs[p]=runs.get(p+1,p+1)
        return runs

    def prove(self,root_of,available=()):
        runs=self._coverage(set(available))
        material=[]
        for cell in self.cells:
            node=cell.node
            if cell.raw or cell.pin is not None or runs.get(node.start,0)>=node.start+node.size:
                continue
            h=root_of(node)
            require(digest(h),'incorrect native subtree digest')
            material.append(h)
        return b''.join(material)

    def verify(self,roots,raw,wire,*,rfc_prefixes=()):
        require(len(roots)==len(self.views) and all(map(digest,roots)) and type(wire) is bytes and len(wire)%32==0
                and type(raw) is dict and all(type(v) is bytes for v in raw.values()), 'invalid common-cut evidence')
        runs=self._coverage(raw)
        newest=self.views[-1]
        nodes={}
        forks=leaves=used=0
        def from_raw(node):
            nonlocal forks,leaves
            if node.size==1:
                leaves+=1
                return TreeHash.leaf(raw[node.start])
            left,right=node.children()
            forks+=1
            return TreeHash.join(from_raw(left),from_raw(right))
        for c in self.cells:
            node=c.node
            key=node.start,node.size,newest.code(node)
            if c.pin is not None:
                h=roots[c.pin]
            elif runs.get(node.start,0)>=node.start+node.size:
                h=from_raw(node)
            else:
                require(used+32<=len(wire),'short shared original witness')
                h=wire[used:used+32]
                used+=32
            nodes[key]=h
        require(used==len(wire),'trailing shared original witness')
        def root(view,node):
            nonlocal forks
            if node is None:
                return TreeHash.empty
            key=node.start,node.size,view.code(node)
            if key not in nodes:
                require(node.size>1,'incomplete native cell partition')
                left,right=node.children()
                nodes[key]=TreeHash.join(root(view,left),root(view,right))
                forks+=1
            return nodes[key]
        for expected,view in zip(roots,self.views,strict=True):
            require(root(view,view.root)==expected,'different original checkpoint or record')
        outcome=dict(cells=len(self.cells),sibling_hashes=used//32,opened_leaves=leaves,internal_hashes=forks,
                     claimed=len(self.required))
        if rfc_prefixes:
            # A strictly later RFC view forces every earlier peak to be evaluated. Reuse already checked suffixes.
            shapes=dict(self.shape_ids)
            extra=0
            derived={}
            available={v.size for v in self.views}
            for m in rfc_prefixes:
                require(uint(m) and m in available and m<newest.size,'unknown strict original prefix')
                right=0
                value=TreeHash.empty
                code=0
                for width in reversed(aligned_widths(0,m)):
                    start=m-right-width
                    slot=start,width,-width
                    require(slot in nodes,'this link did not expose the necessary original peak')
                    if not right:
                        value,code=nodes[slot],-width
                    else:
                        code=shapes.setdefault((-width,code),len(shapes)+1)
                        merged=start,width+right,code
                        if merged not in nodes:
                            nodes[merged]=TreeHash.join(nodes[slot],value)
                            extra+=1
                        value=nodes[merged]
                    right+=width
                derived[m]=value
            outcome.update(rfc_prefixes=derived,additional_rfc_forks=extra)
        return outcome
