"""Authenticate both signs of Ferrers deviations with the original posting hashes and certified fanout."""

from bisect import bisect_left
from pathlib import Path
from tempfile import TemporaryDirectory

from checkpoint_buffer import compact_ref
from ct_cold_disclosure import TreeHash, visit
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_source_batch import aligned_widths
import ferrers_profile as profile
import ferrers_source as service
import margin_source as margin
import nested_postings as posts
import shared_manifest_source as carry


def known(ref,p):
    if p<ref.first or p>ref.last:
        return False
    if p in (ref.first,ref.last) or ref.count==ref.last-ref.first+1:
        return True
    if ref.count<=2:
        return False
    return None


def native_cells(top,positions,split):
    """A canonical multiopening; shared ancestors are disclosed once, and a signed extremum needs no leaf preimage."""
    answers={}
    def descend(node,ref,points):
        pending=[]
        for p in points:
            hit=known(ref,p)
            if hit is None:
                pending.append(p)
            else:
                answers[p]=hit
        if pending:
            (a,left),(b,right)=split(node,ref)
            require(posts.join(left,right)==ref,'posting branch differs from the original source')
            at=bisect_left(pending,right.first)
            descend(a,left,pending[:at])
            descend(b,right,pending[at:])
    ref=top.ref if isinstance(top,posts.Node) else top
    descend(top,ref,sorted(set(positions)))
    return answers


def native_row(top,split):
    def descend(node,ref):
        if ref.count==ref.last-ref.first+1:
            yield from range(ref.first,ref.last+1)
        elif ref.count==2:
            yield ref.first
            yield ref.last
        else:
            (a,left),(b,right)=split(node,ref)
            require(posts.join(left,right)==ref,'full posting differs from the original source')
            yield from descend(a,left)
            yield from descend(b,right)
    ref=top.ref if isinstance(top,posts.Node) else top
    return tuple(descend(top,ref))


def compulsory(frame):
    degree,edge=service.public_groups(frame)
    diff=[0]*(frame.count+1)
    for n,(a,b) in zip(degree,edge,strict=True):
        diff[a]+=1
        if n==b-a+1:
            diff[b+1]-=1
        else:
            diff[a+1]-=1
            diff[b]+=1
            diff[b+1]-=1
    known_counts=[];total=0
    for a in diff[:-1]:
        total+=a;known_counts.append(total)
    d=[n-service.certain(n,e)[0] for n,e in zip(degree,edge,strict=True)]
    return d,known_counts


def residual(frame,fan,mode):
    if mode=='ferrers':
        return service.public_groups(frame)[0],fan
    require(mode=='residual','unknown moment guard')
    d,fixed=compulsory(frame)
    c=[v-a for v,a in zip(fan,fixed,strict=True)]
    require(all(0<=v<=len(d) for v in c) and sum(c)==sum(d),'invalid licensed residual fanout')
    return d,c


def guards(frame,fan,edits,mode,nodes,split):
    d,c=residual(frame,fan,mode)
    changes=profile.decode_changes(frame.count,d,edits)
    order=sorted(range(frame.count),key=lambda p:(-c[p],p))
    answers={};trivial=0;positive=0
    for i,(root,(holes,added)) in enumerate(zip(nodes,changes,strict=True)):
        ref=frame.rows[i][1];check=[]
        for v in (d[i]-1-j for j in holes):
            check.append(frame.base+order[v])
        for v in (d[i]+j for j in added):
            check.append(frame.base+order[v])
        positive+=len(added)
        for p in check:
            if known(ref,p) is not None:trivial+=1
        for p,hit in native_cells(root,check,split).items():
            certain=ref.count==ref.last-ref.first+1 or p in (ref.first,ref.last)
            answers[i,p-frame.base]=False if mode=='residual' and certain else hit
    profile.audit_edits(frame.count,d,c,changes,lambda i,p:answers[i,p])
    return service.Frame(frame,mode,[profile.encode_fanout(c),edits]),positive,trivial


def write_step(buffer):
    def split(node,ref):
        left,right=node.children
        buffer.extend(compact_ref(left.ref)+compact_ref(right.ref))
        return (left,left.ref),(right,right.ref)
    return split


def read_step(reader):
    def split(node,ref):
        a,b=carry._ref(reader),carry._ref(reader)
        return (a,a),(b,b)
    return split


def last_row(frame,nodes,rows):
    """Only the omitted row depends on the signed column totals; all other rows are enumerated natively."""
    active=[i for i,d in enumerate(compulsory(frame)[0]) if d]
    if not active:
        return b'',dict(forks=0,guard_bytes=0,conditional_posting_bytes=0,inferred_rows=0)
    witnesses={};forks={};choices=[]
    for ordinal,i in enumerate(active):
        out=bytearray();count=0
        def split(node,ref):
            nonlocal count
            count+=1
            return write_step(out)(node,ref)
        checked=native_row(nodes[i],split)
        require(checked==tuple(frame.base+p for p in rows[i]),'different ordinary reference posting')
        witnesses[i]=bytes(out);forks[i]=count
        direct=profile.posting([rows[i]],frame.count,bounds=True)
        choices.append((ordinal,i,direct))
    total=sum(map(len,witnesses.values()))
    def price(choice):
        ordinal,i,direct=choice
        remaining=total-len(witnesses[i])
        return len(caps.encode([ordinal,direct]))+remaining+len(caps.encode(remaining))
    ordinal,which,direct=min(choices,key=price)
    body=b''.join(witnesses[i] for i in active if i!=which)
    return [ordinal,direct,body],dict(forks=sum(forks.values())-forks[which],guard_bytes=len(body),
                                     conditional_posting_bytes=len(direct),inferred_rows=1)


def read_last_row(m,refs,item):
    active=[i for i,d in enumerate(compulsory(m)[0]) if d]
    chosen=None
    if active:
        ordinal,code,proof=item
        require(type(ordinal)is int and 0<=ordinal<len(active),'invalid omitted source key')
        chosen=active[ordinal];ref=refs[chosen]
        selected=profile.posting_read(m.count,[ref.count],[(ref.first-m.base,ref.last-m.base)],code)[0]
    else:
        require(item==b'','unexpected direct posting on forced source')
        proof=b''
    reader=Reader(proof);rows=[];fan=[0]*m.count
    for i,ref in enumerate(refs):
        row=selected if i==chosen else tuple(p-m.base for p in native_row(ref,read_step(reader)))
        rows.append(row)
        for p in row:fan[p]+=1
    reader.done()
    return service.Frame(m,'endpoints',profile.posting(rows,m.count,bounds=True)),fan


def make_frame(frame,nodes,rows,mode):
    if mode=='last-row':
        return last_row(frame,nodes,rows)
    wire=bytearray();forks=0
    def split(node,ref):
        nonlocal forks
        forks+=1
        return write_step(wire)(node,ref)
    if mode in ('native','native-margin'):
        selected=[native_row(n,split) for n in nodes]
        require([tuple(frame.base+p for p in row) for row in rows]==selected,'wrong full ordinary posting enumeration')
        return bytes(wire),dict(forks=forks,paired_cells=0,settled_at_root=0,guard_bytes=len(wire))
    full=profile.Matrix.from_rows(frame.count,rows)
    core=full if mode=='ferrers' else profile.Matrix.from_rows(frame.count,[
        () if r[-1]-r[0]+1==len(r) else r[1:-1] for r in rows])
    edits=profile.encode_changes(core.corrections)
    checked,b,trivial=guards(frame,full.fanout,edits,mode,nodes,split)
    require(all(checked.row(i,0,frame.count)==r for i,r in enumerate(rows)),'incorrect honest Ferrers guard')
    fan=profile.encode_fanout(core.fanout)
    return [fan,edits,bytes(wire)],dict(
        forks=forks,paired_cells=b,settled_at_root=trivial,guard_bytes=len(wire),fanout_bytes=len(fan),
        original_fanout_direct_bytes=len(profile.encode_fanout(full.fanout)),
        edits_bytes=len(edits))


def read_frame(m,kind,item):
    refs=[ref for _,ref in m.rows]
    if kind=='last-row':
        return read_last_row(m,refs,item)
    if kind in ('native','native-margin'):
        r=Reader(item)
        rows=[tuple(p-m.base for p in native_row(ref,read_step(r))) for ref in refs]
        block=service.Frame(m,'endpoints',profile.posting(rows,m.count,bounds=True))
        fan=None
    else:
        fan_wire,edits,proof=item
        fan=profile.decode_fanout(m.count,len(refs),fan_wire)
        if kind=='residual':
            _,fixed=compulsory(m)
            fan=[v+a for v,a in zip(fan,fixed,strict=True)]
        r=Reader(proof)
        block,_,_=guards(m,fan,edits,kind,refs,read_step(r))
    r.done()
    return block,fan


def open_source(trust,host,note,packet):
    tag,kind,seal,signed,normalized,frames=packet
    require(tag==b'FEguard1' and kind in ('native','native-margin','last-row','ferrers','residual'),'wrong guard source format')
    with TemporaryDirectory() as directory:
        path=Path(directory)/'seal';path.write_bytes(seal)
        if kind=='native':
            source=carry.verify(trust,path,host,signed,normalized,note)
        else:
            journal,root,epochs,catalogue=margin.authorise(trust,host,path,signed,note)
            n=int.from_bytes(journal[40:48],'big')
            source=carry.disclose(carry.Carry(trust,n,epochs,journal[52:]),signed,normalized,note)
            require(source.binary_views[-1].raw==root,'fanout and original source use different raw roots')
    require(len(frames)==len(source.manifests),'different original number of source frames')
    out=service.History(source.binary_views);table=Directory(TreeHash,False)
    for e,(m,item) in enumerate(zip(source.manifests,frames,strict=True),1):
        block,fan=read_frame(m,kind,item)
        if fan is not None:
            fields=[(key.to_bytes(32,'big'),a.first,a.last,a.count) for key,a in m.rows]
            table.append_leaf(margin.leaf(e,m.base,m.count,source.binary_views[e].raw,margin.fields(fields,fan)))
        out.index(m,block)
    if kind in ('ferrers','residual','last-row'):
        require(table.root()==catalogue,'fanout tape differs from the certified original margins')
    return out,source.manifests


def traverse(frames,points,body,missing):
    for m in frames:
        start=m.base
        for size,expected in zip(aligned_widths(m.base,m.base+m.count),m.roots,strict=True):
            lo=bisect_left(points,start);hi=bisect_left(points,start+size,lo)
            if lo<hi:
                spans=[(p-start,p-start+1) for p in points[lo:hi]]
                root=visit(size,spans,lambda a,n:missing(start+a,n),lambda p:body(start+p),TreeHash.join)
                require(root==expected,'different original RFC payload subtree')
            start+=size


def make_answer(history,frames,requests,tree,raw):
    selected,pins=history.determine(requests)
    points=sorted({p for row in selected for p in row})
    proof=bytearray();cut=tree.at(history.views[-1].size)
    def outside(a,n):
        h=cut.subroot(a,n);proof.extend(h);return h
    traverse(frames,points,lambda p:TreeHash.leaf(raw[p]),outside)
    bridges=[list(consistency_path(tree.at(history.views[e].size),n)) for e,n in sorted(pins)]
    return [b'FErange1',[raw[p] for p in points],bytes(proof),bridges]


def read_answer(history,frames,requests,answer):
    tag,bodies,wire,bridges=answer
    selected,pins=history.determine(requests)
    require(tag==b'FErange1' and len(bridges)==len(pins),'wrong raw query format')
    for (e,n),path in zip(sorted(pins),bridges,strict=True):
        v=history.views[e];verify_consistency(n,v.size,pins[e,n],v.raw,tuple(path))
    points=sorted({p for row in selected for p in row})
    require(len(points)==len(bodies) and all(type(b)is bytes for b in bodies),'different original answer bodies')
    values=dict(zip(points,bodies,strict=True));r=Reader(wire)
    traverse(frames,points,lambda p:TreeHash.leaf(values[p]),lambda a,n:r.take(32));r.done()
    return tuple(tuple((p,values[p]) for p in row) for row in selected)
