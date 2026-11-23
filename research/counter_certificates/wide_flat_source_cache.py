"""Conventional cached flat roots, hot complements and full-hash chains over genuine routed child subtrees."""

from collections import Counter
from hashlib import sha256
from struct import pack

from flat_sha_midstate import EMPTY, FlatSlots, blocks, context, roll_step, rolled, rolled_open, verify_rolled
from flat_sha_order import exposure
from named_prefix_patricia import Archive, Layout


def root_cells(archive,root,bits):
    cells={};forks=[]
    stack=[root] if root else []
    while stack:
        p=stack.pop();node=archive.nodes[p]
        if node.head is not None or node.split>=bits:
            slot=node.address>>(256-bits)
            if slot in cells:
                raise ValueError("overlapping native routed cells")
            cells[slot]=p
        else:
            forks.append(p);stack.extend((node.left,node.right))
    return cells,forks


def frames(edits,expected):
    base=Archive(Layout(0))
    for i,rows in enumerate(edits,1):
        assert base.append(rows)==expected[i]
    return base


def make_profile(archive,bits):
    profiles=[];top=set();old={}
    for v in archive.roots[1:]:
        cells,forks=root_cells(archive,v,bits)
        changed={s for s,val in cells.items() if old.get(s)!=val}
        if not set(old)<=cells.keys():
            raise ValueError("source removed an occupied slot")
        top.update(forks);profiles.append((cells,changed));old=cells
    common=2*(len(archive.nodes)-1-len(top))
    return profiles,common


def policy(order):
    return sha256(b"SForder1"+pack(">H",len(order))+bytes(order)).digest()


def header(bits,mask,permutation):
    width=max(1,((1<<bits)+7)//8)
    return b"SFwide01"+pack(">HB",0,bits)+mask.to_bytes(width,"big")+permutation


def tariffs(profiles,bits):
    # Any new occupancy bit occurs within the first 43 bytes, even at radix 256.
    h=len(header(bits,0,bytes(32)))
    result=[];last=0
    for cells,changed in profiles:
        mask=sum(1<<s for s in cells)
        result.append((mask,sum(1<<s for s in changed),h,last==mask and bool(last)))
        last=mask
    return result


def move_to_end(m,slot):
    return tuple([s for s in range(m) if s!=slot]+[slot])


def hot_last_choice(m,events):
    # Constant work per candidate slot and epoch; no slot list is rescanned to locate its first change.
    cost=[0]*m
    for live,changed,h,reuse in events:
        if not changed:
            continue
        first=(changed&-changed).bit_length()-1
        rank=(live&((1<<first)-1)).bit_count()
        rest=changed^(1<<first)
        next_rank=(live&((rest&-rest)-1)).bit_count()-1 if rest else live.bit_count()-1
        for s in range(m):
            pos=next_rank if s==first else rank-int(s<first and bool(live>>s&1))
            cost[s]+=blocks(h+32*live.bit_count())-((h+32*pos)//64 if reuse else 0)
    slot=min(range(m),key=cost.__getitem__)
    return slot,move_to_end(m,slot),cost[slot]


def first_cohort(profiles,events,bits,cut):
    n=1<<bits
    prefix=events[:cut]
    slot,order,_=hot_last_choice(n,prefix)
    # The common no-switch alternative has no migration. Reorder only if strictly advantageous in sample.
    if exposure(order,prefix)>=exposure(range(n),prefix):
        order=tuple(range(n));slot=order[-1]
    return slot,order


def simulate(archive,profiles,events,bits,order,*,hot=None,exercise=False):
    rule=policy(order);hasher=None;comp=None
    full=used=single=rolled_work=binary_work=0
    old_header=None;old_children={};old_trail=[];old_order=()
    last_root=last_comp=last_hot=None
    total_regular_words=total_rolled_words=total_hot_words=checks=0
    mean=Counter();firsts=Counter();hot_only=0
    stream=sha256();hs=sha256();rs=sha256()
    for e,((cells,edited),(mask,changed,h,reuse)) in enumerate(zip(profiles,events,strict=True)):
        desc=header(bits,mask,rule)
        occupied=tuple(i for i in order if mask>>i&1)
        children={i:archive.nodes[cells[i]].digest for i in occupied}
        assert {i for i in children if children[i]!=old_children.get(i)}==edited
        if not occupied:
            empty=sha256(b"SFempty1"+desc).digest()
            stream.update(empty);hs.update(empty);rs.update(empty)
            continue
        if not edited:
            stream.update(last_root);hs.update(last_hot);rs.update(old_trail[-1])
            continue
        delta={q:children[q] for q in edited}
        shape_change=desc!=old_header
        n=len(children)
        assert n and len(desc)==h
        if hasher is None:
            hasher=FlatSlots(desc,children)
            actual=hasher.initial_blocks
        elif shape_change:
            actual=hasher.patch(delta,header=desc,order=occupied)
        else:
            actual=hasher.patch(delta)
        ref=sha256(desc+b"".join(children.values())).digest()
        assert hasher.root==ref
        stream.update(ref);last_root=ref
        first=min(j for j,k in enumerate(occupied) if k in edited)
        maxcut=(h+32*first)//64 if reuse else 0
        # A single last-child checkpoint is maintained as a byproduct of every recomputed suffix.
        cut_at=(h+32*(n-1))//64
        naive=blocks(h+32*n)
        full+=naive;used+=actual;single+=naive-(cut_at if reuse and cut_at<=maxcut else 0)
        assert actual<=naive-maxcut
        firsts[(n,maxcut)]+=1
        # Earlier interior rolling terms remain usable if both the slot and its child are unchanged. The
        # context hash is in the last link, so a descriptor change does not invalidate every proper prefix.
        shared=0
        for before,k in zip(old_order,occupied):
            if before!=k or old_children[k]!=children[k] or shared+1>=len(old_order) or shared+1>=n:
                break
            shared+=1
        ctx=context(desc,n);rolled_work+=2*(n-shared)+(blocks(20+len(desc)) if shape_change else 0)
        if not old_trail:old_trail=[EMPTY]
        trail=old_trail[:shared+1]
        for j in range(shared,n):
            trail.append(roll_step(j,trail[-1],children[occupied[j]],ctx if j==n-1 else None))
        if exercise:
            assert trail==rolled(desc,tuple(children.values()))
        old_trail=trail;rs.update(trail[-1])
        # Two complete SHA inputs, one full checksum over the non-hot children and one short binary root.
        # The hot slot is fixed by the public policy; non-hot ordering stays canonical under that policy.
        if hot is not None and hot in children:
            rest={k:v for k,v in children.items() if k!=hot}
            cd=b"SFcomp01"+desc[8:]+bytes([hot])
            if comp is None:
                comp=FlatSlots(cd,rest);comps=comp.initial_blocks
            elif cd!=comp.header:
                comps=comp.patch({k:v for k,v in rest.items() if k in edited},header=cd,order=tuple(rest))
            else:
                comps=comp.patch({k:v for k,v in rest.items() if k in edited})
            last_comp=comp.root
            ctx_hot=context(b"SFhotH01"+desc[8:]+bytes([hot]),n)
            last_hot=sha256(b"SFhot001"+ctx_hot+children[hot]+last_comp).digest()
            binary_work+=comps+2+(blocks(20+len(desc)+1) if shape_change else 0)
            hot_only+=edited=={hot}
        else:
            last_hot=ref;binary_work+=actual
        hs.update(last_hot)
        if exercise:
            # Each probe uses a fresh complete ordinary flat SHA; no chaining state is accepted from the server.
            for key in sorted(edited)[:1]+[occupied[-1]]:
                j=occupied.index(key)
                knownval=children[key]
                other=[v for k,v in children.items() if k!=key]
                assert sha256(desc+b"".join([*other[:j],knownval,*other[j:]])).digest()==ref
                wit=rolled_open(trail,tuple(children.values()),[j])
                assert verify_rolled(desc,n,trail[-1],{j:knownval},wit)==2*(n-j)
                if hot is not None and hot in children:
                    if key==hot:
                        recovered=sha256(b"SFhot001"+ctx_hot+knownval+last_comp).digest()
                        hot_words=1
                    else:
                        # The unchanged, complete complement proof plus the occupied hot leaf.
                        source=[knownval if k==key else v for k,v in rest.items()]
                        recovered=sha256(b"SFhot001"+ctx_hot+children[hot]+sha256(cd+b"".join(source)).digest()).digest()
                        hot_words=len(other)
                    assert recovered==last_hot
                else:
                    hot_words=len(other)
                total_regular_words+=len(other);total_rolled_words+=len(wit);total_hot_words+=hot_words;checks+=1
        mean["all_cvs"]=max(mean["all_cvs"],len(hasher.states)-2)
        old_header,old_children,old_order=desc,children,occupied
    return dict(full_blocks=full,cached_flat_blocks=used,one_last_cut_blocks=single,max_extra_flat_cvs=mean["all_cvs"],
                rolling_blocks=rolled_work,hot_split_cached_blocks=binary_work,hot_only_dates=hot_only,
                flat_stream_sha256=stream.hexdigest(),rolling_stream_sha256=rs.hexdigest(),hot_stream_sha256=hs.hexdigest(),
                verified_outer_children=checks,ordinary_sibling_words=total_regular_words,
                rolling_sibling_words=total_rolled_words,hot_split_sibling_words=total_hot_words,
                first_cut_histogram=[[*k,v] for k,v in sorted(firsts.items())])
