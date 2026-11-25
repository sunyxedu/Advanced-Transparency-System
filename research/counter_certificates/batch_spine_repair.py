"""Causal bounded-work retention of genuine aggregate words for simultaneous authenticated history."""

from collections import defaultdict

from batch_spine_hashes import BRANCH,LEAF,NIL,SPINE_EXIT,layout_for,require
from batch_spine_transition import supports


class Weights:
    def __init__(self):
        self.parts={}
        self.total=0

    def put(self,cell,w):
        self.total+=w-self.parts.get(cell,0)
        self.parts[cell]=w


def choose(history,budget):
    require(type(budget) is int and budget>=0,"invalid aggregate repair allowance")
    tables=defaultdict(Weights)
    budget_at={};saved=set();counts=[0,0];peak_a=peak_label=0;last=0
    by_epoch=defaultdict(list)
    for (e,top,prefix),ref in history.owners.items():by_epoch[e].append((top,prefix,ref))
    previous=()
    for e,head in enumerate(history.heads):
        stop=history.ends[e]
        events=history.events[last:stop];last=stop
        if not events:continue
        layout,bounds=layout_for(head.slots,history.profile)
        idx={z:j for j,z in enumerate(bounds)}
        touched=supports([(s,None) for _,s,_ in events],layout)
        for z,b in layout[len(previous):]:
            if e and history.heads[e-1].slots:tables[z,0].put(0,budget_at[history.heads[e-1].token])
        # History emits changed children before the fork or path that refers to them.
        for top,prefix,ref in by_epoch[e]:
            t=history.tokens[ref]
            if t.kind==LEAF:
                budget_at[ref]=2
                continue
            if t.kind==BRANCH:
                z,b=layout[idx[top]-1];parent=tables[z,prefix]
                for c in touched[top,prefix]:
                    v=history.owners[e,z,(prefix<<b)+c]
                    parent.put(c,budget_at[v])
                cost=2*(1<<b)-1+parent.total
                bottom=0
            else:
                require(t.kind==SPINE_EXIT,"unknown native publication type")
                cost=idx[top]-idx[t.bottom]-1
                for z,b in layout[idx[t.bottom]:idx[top]]:
                    own=(t.coordinate>>z)&((1<<b)-1);parent=tables[z,t.coordinate>>(z+b)]
                    cost+=2*(1<<b)-1+parent.total-parent.parts.get(own,0)
                bottom=budget_at[t.child]
            keep=cost>budget
            if keep:saved.add(ref)
            else:peak_a=max(peak_a,cost)
            weight=1+(1 if keep else cost)+bottom
            require(weight<=2*budget+4,"incorrect bound on an original immutable historical label")
            budget_at[ref]=weight;peak_label=max(peak_label,weight);counts[int(keep)]+=1
            if t.kind==SPINE_EXIT:
                for z,b in layout[idx[t.bottom]:idx[top]]:
                    own=(t.coordinate>>z)&((1<<b)-1)
                    tables[z,t.coordinate>>(z+b)].put(own,bottom if z==t.bottom else weight)
        previous=layout
    return saved,dict(allowance=budget,omitted=counts[0],retained=counts[1],peak_omitted_units=peak_a,
                      peak_label_units=peak_label)
