"""Current lexical and hashed source ranges for lazy native Merkle publication."""

from random import Random


class Entry:
    __slots__ = ('address','priority','epoch','lo','hi','latest','left','right')

    def __init__(self,address,priority,epoch):
        self.address=self.lo=self.hi=address
        self.priority=priority
        self.epoch=self.latest=epoch
        self.left=self.right=None

    def refresh(self):
        self.lo=self.left.lo if self.left else self.address
        self.hi=self.right.hi if self.right else self.address
        self.latest=max(self.epoch,self.left.latest if self.left else 0,self.right.latest if self.right else 0)
        return self


def split(tree,key):
    """Discard the old entry at key and split its two open sides."""
    if tree is None:
        return None,None
    if tree.address==key:
        return tree.left,tree.right
    if tree.address<key:
        tree.right,b=split(tree.right,key)
        return tree.refresh(),b
    a,tree.left=split(tree.left,key)
    return a,tree.refresh()


def union(old,patch):
    if old is None or patch is None:
        return patch or old
    if old.priority>patch.priority:
        a,b=split(patch,old.address)
        old.left=union(old.left,a)
        old.right=union(old.right,b)
        return old.refresh()
    a,b=split(old,patch.address)
    patch.left=union(a,patch.left)
    patch.right=union(b,patch.right)
    return patch.refresh()


class RangeIndex:
    def __init__(self,seed):
        self.tree=None
        self.random=Random(seed)
        self.priorities={}
        self.probes=0

    def advance(self,addresses,epoch):
        # Old and new versions of a key share its priority, so a replacement always lands in the same tree.
        stack=[]
        for a in sorted(addresses):
            if a not in self.priorities:
                self.priorities[a]=(self.random.getrandbits(96),a)
            x=Entry(a,self.priorities[a],epoch)
            left=None
            while stack and stack[-1].priority<x.priority:
                left=stack.pop().refresh()
            x.left=left
            if stack:
                stack[-1].right=x
            stack.append(x)
        if stack:
            root=stack[0]
            for x in reversed(stack):
                x.refresh()
            self.tree=union(self.tree,root)

    def extrema(self,lo,hi):
        """Closed address range; it is visited only for a genuinely nonempty Patricia child."""
        stack=[self.tree]
        first=last=None
        latest=0
        while stack:
            node=stack.pop()
            self.probes+=1
            if node is None or node.hi<lo or hi<node.lo:
                continue
            if lo<=node.lo and node.hi<=hi:
                a,b,v=node.lo,node.hi,node.latest
            else:
                if node.left and node.address>lo:stack.append(node.left)
                if node.right and node.address<hi:stack.append(node.right)
                if not lo<=node.address<=hi:
                    continue
                a=b=node.address;v=node.epoch
            if first is None or first>a:first=a
            if last is None or last<b:last=b
            latest=max(latest,v)
        if first is None:
            raise ValueError('empty canonical address interval')
        return first,last,latest
