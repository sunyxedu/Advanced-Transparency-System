"""Exact native recomputation for any number of selected leaves in a bounded number of old rank intervals."""

from functools import lru_cache


class Shapes:
    def __init__(self):
        self.sizes=[0,1]
        self.nodes=[None,None]
        self.index={}
        self.roots=[]

    def collect(self,writer):
        def visit(v,depth):
            if v.value is None:
                return 0
            if v.left is None:
                return 1
            a,b=visit(v.left,depth+1),visit(v.right,depth+1)
            key=depth,a,b
            if key not in self.index:
                self.index[key]=len(self.sizes)
                self.sizes.append(self.sizes[a]+self.sizes[b])
                self.nodes.append(key)
            i=self.index[key]
            assert self.sizes[i]==v.value.count
            return i
        self.roots.append(visit(writer.geometry,0))

    def intervals(self,levels):
        # For a nonempty selection, P is cost of a prefix and S is cost of a suffix.
        fresh=[0,0]
        p=[0,0];s=[0,0];worst=[0,0]
        p_sum=[0,0];s_sum=[0,0];total=[0,0]
        for h,a,b in self.nodes[2:]:
            x,y=self.sizes[a],self.sizes[b]
            ra,rb=fresh[a],fresh[b]
            fresh.append(0 if h in levels else ra+rb+int(x>0 and y>0))
            if not x or not y:
                z=b if not x else a
                for arr in (p,s,worst,p_sum,s_sum,total):
                    arr.append(arr[z])
                continue
            p.append(max(p[a]+rb,p[b]))
            s.append(max(s[a],s[b]+ra))
            worst.append(max(worst[a]+rb,worst[b]+ra,s[a]+p[b]))
            p_sum.append(p_sum[a]+x*rb+p_sum[b])
            s_sum.append(s_sum[a]+s_sum[b]+y*ra)
            total.append(total[a]+total[b]+x*(x+1)//2*rb+y*(y+1)//2*ra+y*s_sum[a]+x*p_sum[b])
        return max(worst[i] for i in self.roots),sum(total[i] for i in self.roots)

    def multiple(self,levels,limit):
        if limit<1:
            raise ValueError('empty historical range cap')
        # Values are maximum joins and child-state witnesses. Zero selects no leaf in this subtree.
        empty=(0,False,False)
        one=(1,True,True)
        rows=[{empty:(0,None)}, {empty:(0,None),one:(0,None)}]
        for h,a,b in self.nodes[2:]:
            aa,bb=rows[a],rows[b]
            if not self.sizes[a] or not self.sizes[b]:
                z=b if not self.sizes[a] else a
                table={state:(fee,('only',state)) for state,(fee,_) in rows[z].items()}
            else:
                table={}
                for l,(left,_) in aa.items():
                    for r,(right,_) in bb.items():
                        runs=l[0]+r[0]-int(l[2] and r[1])
                        if 0<runs<=limit:
                            state=runs,l[1],r[2]
                            if state not in table or table[state][0]<left+right:
                                table[state]=left+right,(l,r)
            table[empty]=(0 if h in levels else aa[empty][0]+bb[empty][0]+int(bool(a and b)),None)
            rows.append(table)
        best,t,choice=max(((fee,t,state) for t,i in enumerate(self.roots) for state,(fee,_) in rows[i].items()
                            if state!=empty),default=(0,0,None))
        selected=[]
        def take(i,state,rank):
            if state==empty:
                return
            if i==1:
                selected.append(rank)
                return
            _,a,b=self.nodes[i]
            pair=rows[i][state][1]
            if pair[0]=='only':
                take(a or b,pair[1],rank)
            else:
                take(a,pair[0],rank)
                take(b,pair[1],rank+self.sizes[a])
        if choice is not None:
            take(self.roots[t],choice,0)
        return best,t,selected
