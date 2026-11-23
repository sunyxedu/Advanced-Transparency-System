"""Compactly open two native histories under an existing resolved BH/BN receipt using public requested fields and shared hidden fields."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack
from types import SimpleNamespace

import binary_historical_control as bi
from causal_graph_cells import Cut
from checkpoint_service import State
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import varint,verified_journal
from detached_graph_read import signed_link
from flat_sorted_source import Anchor
from native_reorder_tape import natural,take
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as bg
from dual_issuer_selective import public_rows


def existing_files(kind,case,n):
    if kind=='BH':
        root=Path('tmp/flat-sorted-source-2026-11-22')
        return root/'approved/flat_sorted_source.id',root/(case+str(n))/'receipt'
    root=Path('tmp/batch-source-cut-2026-11-22')
    require(kind=='BN','unknown original resolved dual certificate')
    return root/'source_cut_issuers.id',root/case/'bridge/receipt'


def parent(trust,images,host,idfile,filename,kind):
    approved=idfile.read_text().strip();journal=verified_journal(host,approved,filename)
    if kind=='BH':
        anchor=Anchor.parse(journal);e,n,raw,vm=anchor.last.epoch,anchor.last.size,anchor.last.raw,anchor.last.chain
        require(anchor.policy==trust.policy,'wrong flat source');refs=anchor.certified
    else:
        cut_image=(idfile.parent/'source_cut_batch.id').read_text().strip()
        require(len(journal)==360 and journal[:40]==b'BNclaim1'+bytes.fromhex(cut_image),'incorrect source-cut bridge')
        j=journal[40:232];require(j[:80]==b'BUcert01'+trust.raw_image+b'CPCARRY1'+trust.policy,'wrong approved original CARRY')
        n=int.from_bytes(j[80:88],'big');e=int.from_bytes(j[88:92],'big');vm=j[92:124];raw=j[124:156]
        refs=((journal[232:264],journal[264:296]),(journal[296:328],journal[328:360]))
    require(0<e<=n and e<trust.rules().stride and len(refs)==2 and
            {x for x,_ in refs}=={bytes.fromhex(images[k]) for k in ('ordinary','grouped')},'different genuine original native authorities')
    return e,n,raw,vm,dict(refs)


def original_nodes(source):
    p=source.trust.rules();a=Directory(TreeHash,True);b=Directory(TreeHash,True)
    for i,(x,y) in enumerate(zip(source.views['ordinary'][1:],source.views['grouped'][1:],strict=True),1):
        a.append_leaf(bi.record(p,i,x,y.cut.continuation));b.append_leaf(bg.issued_leaf(p,i,y.root,y.cut))
    return a.at(a.count),b.at(b.count)


def _cuts(i,public,vm,events,journal,tape):
    _,n,raw,bi_root,bg_root=public
    return State(n,raw,bi_root),Cut(n,events,events,raw,vm,journal,tape),bg_root


def compact_pair(source,requests):
    rows=public_rows(requests);p=source.trust.rules();trees=original_nodes(source);E=trees[0].n
    g=source.views['grouped'][-1];a=source.views['ordinary'][-1]
    out=bytearray()
    if E not in rows:out.extend(a.mapping+g.root)
    out.extend(trees[0].root+trees[1].root+varint(g.cut.events)+g.cut.journal+g.cut.tape)
    middle=sorted(e for e in rows if 0<e<E)
    for e in middle:
        v=source.views['grouped'][e].cut;out.extend(v.continuation+varint(v.events)+v.journal+v.tape)
    if middle:
        spans=[(i-1,i) for i in middle]
        for t in trees:
            visit(E,spans,lambda a,w:None if (a,w)==(E-1,1) else out.extend(t.subroot(a,w)),lambda j:None,lambda a,b:None)
    return bytes(out)


def verify_pair(trust,images,host,idfile,cert,kind,signed,notes,requests,wire):
    E,n,raw,vm,parents=parent(trust,images,host,idfile,cert,kind);rows=public_rows(requests);p=trust.rules()
    require(max(rows)<=E and max(x[1] for x in rows.values())<=n,'later than the genuine dual native parents')
    r=BytesIO(wire)
    if E in rows:
        _,fixed,h,a,b=rows[E];require((fixed,h)==(n,raw),'wrong true terminal')
    else:a,b=take(r,32),take(r,32)
    ha,hb=take(r,32),take(r,32);ne=natural(r);sj,st=take(r,32),take(r,32)
    state,c,group=_cuts(E,(E,n,raw,a,b),vm,ne,sj,st);signed_link(trust.origin,signed,state,notes)
    bases=(bi.genesis(p),bg.genesis(p));terminal=(bi.Endpoint(E,state,vm,ha),bg.State(E,b,c,hb))
    for k,tag,start,end in zip(('ordinary','grouped'),(b'BIclaim1',b'BGclaim2'),bases,terminal,strict=True):
        j=tag+bytes([2,trust.bits])+p.scope+trust.raw_image+start.wire()+end.wire()
        require(sha256(j).digest()==parents[bytes.fromhex(images[k])],'different original parent journal')
    if 0 in rows:
        require(rows[0]==(0,0,TreeHash.empty,bases[0].state.mapping,bases[1].root),'incorrect historical genesis')
    middle=sorted(e for e in rows if 0<e<E);leaves={}
    for e in middle:
        chain=take(r,32);events=natural(r);journal,tape=take(r,32),take(r,32)
        state0,c0,g0=_cuts(e,rows[e],chain,events,journal,tape)
        leaves[e]=bi.record(p,e,state0,chain),bg.issued_leaf(p,e,g0,c0)
    if middle:
        spans=[(i-1,i) for i in middle]
        end_leaves=(bi.record(p,E,state,vm),bg.issued_leaf(p,E,b,c))
        for k,root in enumerate((ha,hb)):
            actual=visit(E,spans,lambda a,w:end_leaves[k] if (a,w)==(E-1,1) else take(r,32),
                         lambda j:leaves[j+1][k],TreeHash.join)
            require(actual==root,'incorrect original issuer history')
    require(not r.read(1),'extra native catalogue bytes')
