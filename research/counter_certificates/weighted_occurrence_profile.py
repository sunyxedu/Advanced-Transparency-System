"""Worst native SHA-256 compression counts for selected occurrence leaves in a source-certified index."""

from collections import Counter
from functools import cache

from rank_page_cover import split_size


def gate(histogram,child,cost):
    for h in range(child+1,child+cost+1):
        histogram[h]+=1
    return child+cost


@cache
def canonical(count):
    """A fixed original RFC group can be priced using its count alone."""
    if count==1:
        return 1,((1,1),)
    cut=split_size(count)
    ha,a=canonical(cut)
    hb,b=canonical(count-cut)
    total=Counter(dict(a))
    total.update(dict(b))
    height=gate(total,max(ha,hb),3)
    return height,tuple(total.items())


def key_histories(roots,groups,*,ordered_keys=None):
    histogram=Counter()
    heights=[]
    for k in ordered_keys if ordered_keys is not None else sorted(roots):
        stops={n.ref for n in groups[k]}
        def scan(node):
            if node.ref in stops:
                height,deltas=canonical(node.ref.count)
                histogram.update(dict(deltas))
                return height
            a,b=node.children
            return gate(histogram,max(scan(a),scan(b)),3)
        heights.append(gate(histogram,scan(roots[k]),2))
    return heights,histogram


def outer(heights,top,*,patricia=None):
    """None is count-balanced; otherwise top is a native counted key tree or a key-labelled Patricia tree."""
    costs=Counter()
    if patricia is not None:
        def native(node):
            if hasattr(node,'key'):
                return patricia[node.key]
            return gate(costs,max(native(node.left),native(node.right)),2)
        if top is not None:
            native(top)
        return costs
    def visit(start,n,x):
        if n==1:
            return heights[start]
        if x is None:
            m=split_size(n)
            a=b=None
        else:
            a,b=x.children
            m=a.count
        return gate(costs,max(visit(start,m,a),visit(start+m,n-m,b)),2)
    if heights:
        visit(0,len(heights),top)
    return costs


def positive_parts(histogram):
    h=max(histogram,default=0)
    profile=[0]*(h+1)
    for j in reversed(range(h)):
        profile[j]=profile[j+1]+histogram[j+1]
    return profile


def costs(positive,queries):
    return [min(j*k+x for j,x in enumerate(positive)) for k in queries]
