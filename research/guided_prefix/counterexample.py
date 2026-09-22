"""A diagnostic misuse: relaxed reuse bits with unsized branch digests.

This is not an attack on CT or on the earlier exact-shape verifier. The
positive control retains the split-size commitment used by the new protocol.
"""
import hashlib
import model


CONTEXT = bytes([0x43])*32


def branch(children, sized):
    data = bytes([0x10+len(children)])
    if sized:
        data += b''.join(x.size.to_bytes(8,'big') for x in children[:-1])
    data += b''.join(x.digest for x in children)
    return model.crypto.Summary(sum(x.size for x in children),hashlib.sha384(data).digest())


def full(node,record,sized):
    if node.size==1:
        return model.crypto.leaf(CONTEXT,record)
    return branch(tuple(full(x,record,sized) for x in node.children()),sized)


def opening(node,index,record,sized):
    steps=[]
    while node.size>1:
        children=node.children()
        slot=next(i for i,x in enumerate(children) if x.start<=index<x.start+x.size)
        steps.append((slot,tuple(full(x,record,sized) for i,x in enumerate(children) if i!=slot)))
        node=children[slot]
    return tuple(reversed(steps))


def opened(index,record,steps,sized):
    value=model.crypto.leaf(CONTEXT,record)
    at=0
    for slot,siblings in steps:
        children=list(siblings)
        children.insert(slot,value)
        at+=sum(x.size for x in children[:slot])
        value=branch(children,sized)
    assert at==index
    return value


def close(cut,ops,sized):
    stack=[]
    cursor=0
    for op in ops:
        if op==0:
            stack.append(cut[cursor]); cursor+=1
        else:
            stack[-op:]=[branch(stack[-op:],sized)]
    assert cursor==len(cut) and len(stack)==1
    return stack[0]


def exercise(sized):
    p=model.Profile(2,0)
    old=model.prior.root(8,p,'flat')
    new=model.prior.root(9,p,'flat')
    old_left,old_right=old.children()
    new_prefix,new_leaf=new.children()
    new_left,new_right=new_prefix.children()
    assert (old_left.size,old_right.size,new_left.size,new_right.size)==(6,2,4,4)
    index=4
    # The old opening uses the six-record left child. The new opening uses
    # the four-record right child. Opposite siblings are deliberately opaque.
    left=full(old_left,b'old record A',sized)
    right=full(new_right,b'conflicting record B',sized)
    old_sibling=model.crypto.Summary(2,right.digest)
    new_sibling=model.crypto.Summary(4,left.digest)
    shared=branch((left,old_sibling),sized)
    suffix=full(new_leaf,b'suffix',sized)
    proof=model.Proof((shared.digest,suffix.digest),model.pack([1]))
    cut,prefix,a,b,work=model.plan(8,9,p,'flat',2,proof.flags)
    assert cut==((0,8),(8,9)) and prefix==1 and work['flags_consumed']==1
    summaries=tuple(model.crypto.Summary(end-start,digest) for (start,end),digest in zip(cut,proof.digests))
    old_raw,new_raw=close(summaries[:prefix],a,sized),close(summaries,b,sized)
    wrap=lambda value:model.crypto.wrap(CONTEXT,2,0,'flat',value)
    old_cp,new_cp=wrap(old_raw),wrap(new_raw)
    old_steps=opening(old_left,index,b'old record A',sized)+((0,(old_sibling,)),)
    new_steps=opening(new_right,index,b'conflicting record B',sized)+((1,(new_sibling,)),(0,(suffix,)))
    assert wrap(opened(index,b'old record A',old_steps,sized))==old_cp
    conflict=wrap(opened(index,b'conflicting record B',new_steps,sized))==new_cp
    if sized:
        verifier=model.Verifier(CONTEXT,2,0,'flat')
        verifier.consistency(old_cp,new_cp,proof)
        verifier.inclusion(old_cp,index,b'old record A',model.crypto.Inclusion(old_steps))
        try:
            verifier.inclusion(new_cp,index,b'conflicting record B',model.crypto.Inclusion(new_steps))
        except AssertionError:
            pass
        else:
            raise AssertionError('split-size control accepted conflicting records')
    assert conflict == (not sized)
    return {'split_sizes_authenticated':sized,'old_size':8,'new_size':9,'protected_index':index,
            'old_split':[6,2],'new_split':[4,4],'consistency_accepted':True,
            'old_inclusion_accepted':True,'conflicting_new_inclusion_accepted':conflict,
            'old_checkpoint':old_cp.digest.hex(),'new_checkpoint':new_cp.digest.hex()}


if __name__=='__main__':
    import json
    print(json.dumps([exercise(False),exercise(True)],indent=2))
