"""Worst historical native proof generation over every positive leaf and page-level archive design."""

from collections import defaultdict

from rank_page_cover import split_size


class Shapes:
    """Intern cost recurrences by page level and child shapes, while counting both disjoint inputs."""
    def __init__(self,archive):
        self.nodes=[None]
        self.sizes=[1]
        terms={}
        def join(level,a,b):
            k=level,a,b
            if k not in terms:
                terms[k]=len(self.nodes)
                self.nodes.append(k)
                self.sizes.append(self.sizes[a]+self.sizes[b])
            return terms[k]
        updates=defaultdict(dict)
        for page,versions in enumerate(archive.history):
            for t,spec in zip(versions.dates,versions.values,strict=True):
                updates[t][page]=spec
        pages={}
        parents={}
        shape={}
        self.roots=[]
        for epoch,head in enumerate(archive.heads):
            edits=updates[epoch]
            for i in edits:
                old=pages.get(i)
                if old is not None and old.level:
                    for child in old.slots:
                        if parents.get(child)==i:
                            parents.pop(child)
            pages.update(edits)
            for i,p in edits.items():
                if p.level:
                    parents.update((child,i) for child in p.slots)
            dirty=set()
            for pid in edits:
                while pid is not None and pid not in dirty:
                    dirty.add(pid)
                    pid=parents.get(pid)
            for i in sorted(dirty,key=lambda pid:pages[pid].level):
                p=pages[i]
                def group(start,width):
                    if not width:
                        return None
                    if width==1:
                        return shape[p.slots[start]] if p.level else 0
                    m=split_size(width)
                    return join(p.level,group(start,m),group(start+m,width-m))
                shape[i]=group(0,len(p.slots))
            root=shape[head.page]
            assert head.count==(0 if root is None else self.sizes[root])
            self.roots.append(root)

    def singles(self,levels):
        fresh=[0]
        worst=[0]
        total=[0]
        for h,a,b in self.nodes[1:]:
            fresh.append(0 if h in levels else 1+fresh[a]+fresh[b])
            worst.append(max(worst[a]+fresh[b],worst[b]+fresh[a]))
            total.append(total[a]+total[b]+self.sizes[a]*fresh[b]+self.sizes[b]*fresh[a])
        ids=[i for i in self.roots if i is not None]
        if not ids:
            return 0,0,None,None
        root=max(ids,key=worst.__getitem__)
        x=root
        leaf=0
        while x:
            _,a,b=self.nodes[x]
            if worst[a]+fresh[b]>=worst[b]+fresh[a]:
                x=a
            else:
                leaf+=self.sizes[a]
                x=b
        return worst[root],sum(total[i] for i in ids),self.roots.index(root),leaf

    def batches(self,levels,bound):
        """P_v(0) is a missing sibling's cold reconstruction, and P_v(k>0) is an attaining maximum."""
        rows=[(0,0)]
        for i,(h,a,b) in enumerate(self.nodes[1:],1):
            left,right=rows[a],rows[b]
            n,m=len(left)-1,len(right)-1
            row=[0 if h in levels else 1+left[0]+right[0]]
            for k in range(1,min(bound,n+m)+1):
                row.append(max(left[j]+right[k-j] for j in range(max(0,k-m),min(n,k)+1)))
            rows.append(tuple(row))
        return rows

    def batch_witness(self,rows,k):
        possible=[(t,i) for t,i in enumerate(self.roots) if i is not None and k<len(rows[i])]
        t,root=max(possible,key=lambda x:rows[x[1]][k])
        targets=[]
        todo=[(root,0,k)]
        while todo:
            node,start,need=todo.pop()
            if not need:
                continue
            if not node:
                assert need==1
                targets.append(start)
            else:
                _,a,b=self.nodes[node]
                n,m=len(rows[a])-1,len(rows[b])-1
                use=next(j for j in range(max(0,need-m),min(need,n)+1) if rows[a][j]+rows[b][need-j]==rows[node][need])
                todo.extend(((b,start+self.sizes[a],need-use),(a,start,use)))
        return t,targets,rows[root][k]
