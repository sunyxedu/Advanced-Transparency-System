"""One original old-root cut for all exact minimum-work +1 merges in an actual release."""

from catalog_splice_epoch import peak_sizes, untouched
from catalog_splice_height import refine_height,try_refine_height
from certify_catalog_height_price import backward
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import _decode, _encode, digest
from ordered_catalog_splice import assemble, coarsest
from packed_digit_runs import require


def pieces_with_rules(base, rules):
    """Apply only the explicitly selected optional splits in genuine global rank spans."""
    chosen=[]
    start=0
    remaining=set(rules)
    for side,v in base:
        stack=[(start,v)]
        start+=v.head.n
        while stack:
            i,node=stack.pop()
            key=(i,node.head.n)
            if key in remaining:
                require(node.left is not None and node.right is not None,'unopened optional native split')
                remaining.remove(key)
                stack.extend(((i+node.left.head.n,node.right),(i,node.left)))
            else:
                chosen.append((side,node))
    require(not remaining,'inapplicable optional split in an old catalogue')
    return chosen


def selected_rules(base, selected, split):
    stops={v for _,v in selected}
    rules=[]
    start=0
    for _,v in base:
        stack=[(start,v)]
        start+=v.head.n
        while stack:
            i,node=stack.pop()
            if node not in stops:
                require(node.left is not None and node.right is not None,'invalid chosen refinement')
                rules.append((i,node.head.n))
                split(node)
                stack.extend(((i+node.left.head.n,node.right),(i,node.left)))
    return rules


def carries(peaks,incoming,select,closed,split):
    out=list(peaks)
    merges=forced=extra=joins=0
    for node in incoming:
        require(node.head.n==1,'unlicensed nonprimitive fresh occurrence')
        while out and out[-1].head.n==node.head.n:
            a=out.pop()
            n=a.head.n+node.head.n
            cap=(n-1).bit_length()+1
            base=coarsest(a,node,on_split=split)
            final=select(merges,base,cap,a,node)
            final_node=assemble([v for _,v in final])
            require(final_node.head.n==n and final_node.head.height<=cap,'unacceptable actual sorted peak height')
            if closed is not None:
                closed(a,node,final_node,final)
            forced+=len(base)-2
            extra+=len(final)-len(base)
            joins+=len(final)-1
            merges+=1
            node=final_node
        out.append(node)
    return out,dict(merges=merges,forced_splits=forced,voluntary_splits=extra,new_connectors=joins)


def plan_local_merge(left,right,base,cap,split_budget):
    if split_budget is None:
        return refine_height(base,cap),False
    final=try_refine_height(base,cap,split_budget)
    if final is not None:
        return final,False
    from macro_height_splice import macro_refine
    final,_=macro_refine(left,right,base)
    return final,True


def publish(old,incoming,*,closed=None,certify=False,split_budget=None):
    """Return a time fringe, one byte packet, and native work for this original issue."""
    n=sum(v.head.n for v in old)
    require([v.head.n for v in old]==peak_sizes(n),'incorrect earlier ranked forest')
    keep=untouched(n,len(incoming))
    active=old[keep:]
    known,opened=set(active),set()
    def expose(v):
        if v in known and v not in opened:
            require(v.left is not None and v.right is not None,'invalid expansion of source')
            opened.add(v)
            known.update((v.left,v.right))
    plan=[]
    fallbacks=0
    def compile(i,base,cap,left,right):
        nonlocal fallbacks
        final,used_macro=plan_local_merge(left,right,base,cap,split_budget)
        fallbacks+=used_macro
        extras=selected_rules(base,final,expose)
        require(len(extras)==len(final)-len(base),'optional split price mismatch')
        if extras:
            if certify:
                require(backward(base,cap,len(extras)-1)<0,'cheaper genuine source cut also fits')
            plan.append([i,extras])
        return final
    tail,work=carries(active,incoming,compile,closed,expose)
    if split_budget is not None:
        work['budget_fallbacks']=fallbacks
    cut=_encode(active,known-opened) if active else b''
    return [*old[:keep],*tail],encode([b'LOCcap01',cut,plan]),work


def verify(n,old_pins,incoming,wire,*,claimed=None):
    """Authenticate exactly the new roots; local-minimality is checked separately."""
    sizes=peak_sizes(n)
    require(len(old_pins)==len(sizes),'wrong registered earlier root count')
    keep=untouched(n,len(incoming))
    tag,cut,encoded=decode(wire)
    require(tag==b'LOCcap01' and type(encoded) is list,'incorrect height-control update packet')
    if keep<len(sizes):
        active=[v for v,_ in _decode(old_pins[keep:],cut)]
        require([v.head.n for v in active]==sizes[keep:],'wrong protected original old peak sizes')
    else:
        require(not cut,'unexpected old peak material')
        active=[]
    plan={}
    last=-1
    for no,rule in encoded:
        require(type(no) is int and no>last and type(rule) is list and rule,'invalid extra-cut selector')
        last=no
        require(all(type(r) is list and len(r)==2 and all(type(x) is int for x in r) and
                    r[0]>=0 and r[1]>=2 for r in rule),'bad native range selector')
        pairs={tuple(r) for r in rule}
        require(len(pairs)==len(rule),'repeated native range selector')
        plan[no]=pairs
    def choose(i,base,cap,left,right):
        return pieces_with_rules(base,plan.pop(i,())) if i in plan else base
    tail,work=carries(active,incoming,choose,None,None)
    require(not plan,'extra condition for a nonexisting merge')
    pins=[*old_pins[:keep],*[digest(v) for v in tail]]
    require(sizes[:keep]+[v.head.n for v in tail]==peak_sizes(n+len(incoming))
            and (claimed is None or pins==list(claimed)),'wrong purported sorted catalogue heads')
    return pins,work
