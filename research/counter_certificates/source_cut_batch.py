"""Project a requested set of independent normalized cutoff journals from one unchanged original CARRY execution."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import checkpoint_manifest
from ct_cold_disclosure import TreeHash,visit
import derived_source_cut as single
import fork_checkpoint as carry
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_source_batch import aligned_widths,fold,push_aligned
from shared_manifest_source import stored_frame
from vindex_history import digest,uint


def _cuts(cuts,n):
    require(0<len(cuts)<1<<32 and all(uint(v) and 0<v<=n for v in cuts)
            and all(a<b for a,b in zip(cuts,cuts[1:])),'invalid or repeated cutoff')


def _crosses(cuts,lo,hi):
    i=bisect_right(cuts,lo)
    return i<len(cuts) and cuts[i]<=hi


def _raw(i,w,cuts,known,load):
    if not _crosses(cuts,i,i+w-1):h=load(i,w)
    else:h=TreeHash.join(_raw(i,w//2,cuts,known,load),_raw(i+w//2,w//2,cuts,known,load))
    known[i,w]=h
    return h


def _put_group(out,node,cuts):
    ref=node.ref
    if not _crosses(cuts,ref.first,ref.last):
        out.extend(ref.root)
        return
    left,right=node.children
    if left.ref.count>1:out.extend(pack('>Q',left.ref.last))
    if right.ref.count>1:out.extend(pack('>Q',right.ref.first))
    _put_group(out,left,cuts);_put_group(out,right,cuts)


def _get_group(r,first,last,n,cuts):
    require(0<n<=last-first+1 and (n==1)==(first==last),'impossible original posting extent')
    if not _crosses(cuts,first,last):
        return hist.Node(hist.Ref(first,last,n,r.take(32)))
    left=1<<((n-1).bit_length()-1)
    mid=first if left==1 else r.number(8)
    start=last if n-left==1 else r.number(8)
    require(first<=mid<start<=last,'unordered original posting split')
    return hist.Node.branch(_get_group(r,first,mid,left,cuts),_get_group(r,start,last,n-left,cuts))


def _prefix(node,cut):
    if cut<=node.ref.first:return None
    if node.ref.last<cut:return node.ref
    left,right=node.children
    if cut<=left.ref.last:return _prefix(left,cut)
    if cut<=right.ref.first:return left.ref
    return hist.join(left.ref,_prefix(right,cut))


def frames_evidence(archive,cuts,begin,epochs):
    views=archive.views['ordinary'];out=bytearray()
    tree=archive.tree.at(views[epochs].size)
    base=views[begin].size
    for i in range(begin,epochs):
        end=views[i+1].size
        selected=cuts[bisect_right(cuts,base):bisect_left(cuts,end)]
        header,nodes=stored_frame(archive,i,base,end,rows=bool(selected))
        out.extend(pack('>II',header.count,header.groups))
        p=base
        def write(a,w):
            h=tree.subroot(a,w);out.extend(h);return h
        for w,root in zip(aligned_widths(base,end),header.tiles,strict=True):
            require(_raw(p,w,selected,{},write)==root,'original raw tree has changed');p+=w
        if selected:
            for key,node in nodes:
                ref=node.ref
                out.extend(key.to_bytes(32,'big')+pack('>QQQ',ref.first,ref.last,ref.count))
                _put_group(out,node,selected)
        else:out.extend(header.names)
        base=end
    return bytes(out)


def evidence(archive,journal,cuts):
    cuts=tuple(cuts);views=archive.views['ordinary'];_cuts(cuts,views[-1].size)
    tag=b'BUinput1'+archive.trust.raw_image+journal+pack('>I',len(cuts))
    return tag+b''.join(pack('>Q',v) for v in cuts)+frames_evidence(archive,cuts,0,len(views)-1)


@dataclass(frozen=True,slots=True)
class Cut:
    size:int
    epoch:int
    chain:bytes
    raw:bytes

    def encode(self):
        require(uint(self.size) and 0<self.epoch<=self.size and self.epoch<1<<32 and digest(self.chain) and digest(self.raw),
                'invalid projected public row')
        return pack('>QI',self.size,self.epoch)+self.chain+self.raw

    def journal(self,policy):return carry.source_journal(policy,self.size,self.epoch,self.chain)


def row_hash(row):return TreeHash.leaf(b'BUrow001'+row.encode())


def catalogue(rows):
    tree=Directory(TreeHash,True)
    for v in rows:tree.append_leaf(row_hash(v))
    return tree.at(len(rows))


def verify(image,original,proof):
    """Check the joint disclosure. The caller authenticates the parent journal under image and verifies its signed raw link."""
    require(digest(image) and len(original)==84 and original[:8]==b'CPCARRY1','wrong original source')
    policy=original[8:40];end=int.from_bytes(original[40:48],'big');epochs=int.from_bytes(original[48:52],'big')
    r=Reader(proof);require(r.take(8)==b'BUinput1' and r.take(32)==image and r.take(84)==original,'different original parent')
    count=r.number(4);require(count*8<=len(r.data)-r.at,'truncated query vector')
    cuts=tuple(r.number(8) for _ in range(count));_cuts(cuts,end)
    raw,rows=_frames(policy,end,epochs,original[52:],cuts,r,0,0,carry.EMPTY_CHAIN,[])
    return b'BUcert01'+image+original+raw+pack('>I',len(rows))+catalogue(rows).root,rows


def _frames(policy,end,epochs,end_chain,cuts,r,begin,base,old,peaks):
    rows=[]
    for epoch in range(begin+1,epochs+1):
        size=r.number(4);groups=r.number(4);stop=base+size
        require(0<size<=1<<20 and stop<=end,'inconsistent original frame bounds')
        here=cuts[bisect_right(cuts,base):bisect_left(cuts,stop)]
        raw={};start=base;tiles=[]
        for w in aligned_widths(base,stop):
            tiles.append(_raw(start,w,here,raw,lambda a,w:r.take(32)));start+=w
        if here:
            handles=[]
            for _ in range(groups):
                key=r.number(32);first,last,n=r.number(8),r.number(8),r.number(8)
                require(base<=first<=last<stop,'posting outside original source frame')
                handles.append((key,_get_group(r,first,last,n,here)))
            require(len({k for k,_ in handles})==groups,'duplicate routed original key')
            full=checkpoint_manifest.Manifest(policy,base,size,tuple(tiles),tuple((k,v.ref) for k,v in handles)).statement()
            for t in here:
                before=list(peaks);p=base;pieces=[]
                for w in aligned_widths(base,t):
                    h=raw[p,w];pieces.append(h);push_aligned(before,w,h);p+=w
                selected=((k,_prefix(v,t)) for k,v in handles)
                part=checkpoint_manifest.Manifest(policy,base,t-base,tuple(pieces),tuple((k,v) for k,v in selected if v)).statement()
                rows.append(Cut(t,epoch,carry.append(old,part),fold(tuple(h for _,h in before))))
        else:full=single._statement(policy,base,size,groups,tiles,r.take(32))
        old=carry.append(old,full)
        for w,h in zip(aligned_widths(base,stop),tiles,strict=True):push_aligned(peaks,w,h)
        if _crosses(cuts,stop-1,stop):rows.append(Cut(stop,epoch,old,fold(tuple(h for _,h in peaks))))
        base=stop
    r.done()
    require(base==end and old==end_chain and tuple(v.size for v in rows)==cuts,'different original semantic history')
    return fold(tuple(h for _,h in peaks)),rows


def suffix(policy,authenticated_terminal,cuts,proof):
    """The authenticated terminal must bind its original CPCHAIN and raw root in the SAME source execution."""
    epoch,end=authenticated_terminal.epoch,authenticated_terminal.size
    require(digest(policy) and digest(authenticated_terminal.chain) and digest(authenticated_terminal.raw),'invalid trusted terminal')
    cuts=tuple(cuts);_cuts(cuts,end)
    r=Reader(proof);begin,base=r.number(4),r.number(8)
    require(0<=begin<epoch and begin<=base<cuts[0] and (base==0)==(begin==0),'invalid start of source suffix')
    old=r.take(32) if begin else carry.EMPTY_CHAIN
    peaks=[(w,r.take(32)) for w in aligned_widths(0,base)]
    raw,rows=_frames(policy,end,epoch,authenticated_terminal.chain,cuts,r,begin,base,old,peaks)
    require(raw==authenticated_terminal.raw,'raw peaks disagree with source-certified terminal')
    return rows


def expose(rows,ids):
    tree=catalogue(rows);out=bytearray()
    spans=[(i,i+1) for i in ids]
    visit(tree.n,spans,lambda a,w:out.extend(tree.subroot(a,w)),lambda _:None,lambda _a,_b:None)
    return bytes(out)


def read(issuer,policy,cut_sizes,journal,positions,rows,witness):
    require(len(journal)==192 and journal[:80]==b'BUcert01'+issuer+b'CPCARRY1'+policy,'unapproved parent or policy')
    source_end=int.from_bytes(journal[80:88],'big');count=int.from_bytes(journal[156:160],'big')
    require(0<len(positions)==len(rows)==len(cut_sizes) and all(uint(i) and i<count for i in positions)
            and all(a<b for a,b in zip(positions,positions[1:])),'invalid projected row selectors')
    require(tuple(v.size for v in rows)==tuple(cut_sizes) and all(v.size<=source_end for v in rows),'different requested cutoffs')
    r=Reader(witness);leaves={i:row_hash(v) for i,v in zip(positions,rows,strict=True)}
    root=visit(count,[(i,i+1) for i in positions],lambda _a,_w:r.take(32),leaves.__getitem__,TreeHash.join)
    r.done();require(root==journal[160:],'projected cut vector differs from certified source')
    return tuple((v.journal(policy),v.raw) for v in rows)
