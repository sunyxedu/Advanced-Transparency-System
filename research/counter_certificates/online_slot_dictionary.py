"""Authenticate original group transitions, mutable per-key slot state, and precise historical key windows."""

from copy import copy
from dataclasses import dataclass
from struct import pack
from threading import RLock

import authenticated_slot_kernel as slots
import binary_historical_control as binary
from checkpoint_manifest import Manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import joint_binary_map as joint
from monotone_graph import Reader
from nested_binary_control import parse_cut
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency,verify_inclusion
from rfc_source_batch import aligned_widths,fold,push_aligned
import selective_manifest_frame as original_frame
from shared_issuance_cover import verify_with_clocks
import shared_manifest_source as carry
from shared_window_service import release
import single_posting_merkle as pat
from vindex_history import digest,uint


@dataclass(frozen=True,slots=True)
class Pin:
    epoch:int
    size:int
    raw:bytes
    chain:bytes
    aux:bytes

    def underlying(self):
        return self.epoch,self.size,self.raw,self.chain


class Source:
    """The remote wire establishes source rows through genuine, separately installed original programs."""
    def __init__(self,kind,verified,projection=None):
        require(kind in ("ordinary","grouped"),"unsupported original directory for historical pins")
        self.kind,self.verified,self.projection=kind,verified,projection
        self.scope=verified[0].scope
        self.epochs=verified[1].index

    @classmethod
    def cold(cls,kind,trust,image,host,receipt,signed,notes=None,*,normalized=None):
        if normalized is not None:
            projection=carry.verify(trust,receipt,host,signed,normalized,notes)
            original=projection.binary if kind=="ordinary" else projection.grouped
            return cls(kind,original,projection)
        if kind=="ordinary":
            result=binary.verify_source(trust,image,[receipt],host,signed,notes)
        else:
            require(kind=="grouped","unknown original proof profile")
            result=registered_rows.verify_source(trust,image,[receipt],host,signed,notes,grouped=True,joint_births=True)
        return cls(kind,result)

    def pins(self,ids,proof):
        if self.projection is None:
            views,clocks=verify_with_clocks(self.verified,ids,proof)
        else:
            require(proof==b"" and all(uint(i) and i<=self.epochs for i in ids),"invalid carried issuance")
            known=self.projection.binary_views if self.kind=="ordinary" else self.projection.grouped_views
            views={i:known[i] for i in ids}
            clocks={i:self.projection.grouped_views[i].cut.continuation for i in ids}
        pins={}
        for i,v in views.items():
            n,raw,aux=release(self.kind,v)
            pins[i]=Pin(i,n,raw,clocks[i],aux)
        return pins,views,clocks

    def rows(self,e,proof):
        require(uint(e) and 0<e<=self.epochs and type(proof) is list and len(proof)==2,"unissued source frame")
        heads,data=proof
        pins,views,clocks=self.pins((e-1,e),heads)
        if self.projection is None:
            term=original_frame.verify(self.verified,views,clocks,e,data,(),{})
            require((term.lo,term.hi)==(pins[e-1].size,pins[e].size),"different original frame bounds")
            rows=term.rows
        else:
            require(data==b"","unused group projection for carried source")
            rows=self.projection.manifests[e-1].rows
        return pins[e-1],pins[e],rows

    def frame_proof(self,e,catalogue,manifest):
        if self.projection is not None:
            return [b"",b""]
        ids=(e-1,e)
        heads=catalogue.prove(ids)
        _,views,clocks=self.pins(ids,heads)
        part=original_frame.encode(self.verified,views,clocks,e,manifest,(),{})
        return [heads,part]

    def view_proof(self,e,catalogue):
        return b"" if self.projection is not None else catalogue.prove((e,))


@dataclass(frozen=True,slots=True)
class View:
    epoch:int
    size:int
    raw:bytes
    chain:bytes
    mapping:bytes

    def wire(self):
        require(uint(self.epoch) and uint(self.size) and all(map(digest,(self.raw,self.chain,self.mapping))),
                "invalid native slot issuance")
        return pack(">QQ",self.epoch,self.size)+self.raw+self.chain+self.mapping

    @classmethod
    def parse(cls,data):
        r=Reader(data)
        v=cls(r.number(8),r.number(8),r.take(32),r.take(32),r.take(32))
        r.done()
        return v

    def source_pin(self):
        return self.epoch,self.size,self.raw,self.chain


@dataclass(frozen=True,slots=True)
class Checkpoint:
    scope:bytes
    view:View
    history:bytes


def genesis(source):
    p=source.verified[0]
    return Checkpoint(source.scope,View(0,0,TreeHash.empty,p.initial_vm,pat.EMPTY),TreeHash.empty)


def issued(scope,view):
    return TreeHash.leaf(b"OSissue1"+scope+view.wire())


def _history(scope,old,new_view,peaks):
    widths=aligned_widths(0,old.view.epoch)
    require(type(peaks) is bytes and len(peaks)==32*len(widths),"wrong original slot issuance frontier")
    values=tuple(peaks[j:j+32] for j in range(0,len(peaks),32))
    require(fold(values)==old.history,"unbound published prefix of slot issuances")
    stack=list(zip(widths,values,strict=True))
    push_aligned(stack,1,issued(scope,new_view))
    return fold(tuple(h for _,h in stack))


def advance(source,old,packet,*,expected=None,old_aux=None,new_aux=None):
    """Independent transition from a previously verified checkpoint. It requires no publisher database."""
    obj=caps.decode(packet)
    require(type(obj) is list and len(obj)==7 and obj[0]==b"OSstep01","invalid mutable original-slot proof")
    _,e,source_evidence,cut,older,cell_evidence,issuance_peaks=obj
    require(uint(e) and old.scope==source.scope and old.view.epoch+1==e and type(cut) is bytes,
            "nonconsecutive slot transition or different original policy")
    previous,current,rows=source.rows(e,source_evidence)
    require(old.view.source_pin()==previous.underlying() and (old_aux is None or old_aux==previous.aux)
            and (new_aux is None or new_aux==current.aux),"different original raw or native auxiliary issuance")
    r=Reader(older)
    cells=slots.Access(packet=cell_evidence)
    mapped=old.view.mapping
    if rows:
        base,known=parse_cut(cut)
        require((base.digest if base else pat.EMPTY)==mapped,"unbound previous mutable slot dictionary")
        updated={}
        for k,g in rows:
            require(k not in updated and previous.size<=g.first<=g.last<current.size,"repeated or misplaced group")
            prior=slots.Key.read(r) if k in known else slots.EMPTY
            require(prior.head(source.scope,k)==known.get(k),"different prior authenticated key frontier")
            key=slots.append(prior,g,cells)
            updated[k]=pat.leaf(k,key.head(source.scope,k))
        keys=sorted(updated)
        mapped=joint.merge(base,keys,[updated[k] for k in keys],0,len(keys)).digest
    else:
        require(not cut,"unused map proof for empty source frame")
    r.done()
    cells.finish()
    view=View(*current.underlying(),mapped)
    tip=Checkpoint(source.scope,view,_history(source.scope,old,view,issuance_peaks))
    require(expected is None or tip==expected,"different claimed slot issuance")
    return tip


def replay(source,packets,*,expected=None,through=None):
    """Cold verification from the authenticated source genesis; return a locally established tip."""
    tip=genesis(source)
    for packet in packets:
        tip=advance(source,tip,packet)
    require((expected is None or tip==expected) and (through is None or tip.view.epoch==through),
            "incorrect end of the slot replay")
    return tip


def retained(source,original_frames=None,*,through=None):
    """Rebuild with a full local dictionary. Only the original source evidence is received."""
    if through is None:
        through=source.epochs
    require(uint(through) and through<=source.epochs,"unknown retained-state horizon")
    if original_frames is None:
        require(source.projection is not None,"original issued frame openings required")
        original_frames=([b"",b""] for _ in range(through))
    frames=iter(original_frames)
    missing=object()
    directory=joint.JointDirectory()
    archive={}
    keys={}
    history=Directory(TreeHash,True)
    saved=[genesis(source)]
    for e in range(1,through+1):
        proof=next(frames,missing)
        require(proof is not missing,"missing original frame for retained verifier")
        previous,current,rows=source.rows(e,proof)
        require(saved[-1].view.source_pin()==previous.underlying(),"disconnected original publication")
        access=slots.Access(archive=archive,disclose=False)
        heads={}
        for k,g in rows:
            require(k not in heads and previous.size<=g.first<=g.last<current.size,"repeated or misplaced original key")
            key=slots.append(keys.get(k,slots.EMPTY),g,access)
            keys[k]=key
            heads[k]=key.head(source.scope,k)
        access.store()
        if heads:
            ordered=sorted(heads)
            directory.node=joint.merge(directory.node,ordered,[pat.leaf(k,heads[k]) for k in ordered],0,len(ordered))
        view=View(*current.underlying(),directory.root)
        history.append_leaf(issued(source.scope,view))
        saved.append(Checkpoint(source.scope,view,history.root()))
    require(next(frames,missing) is missing,"extra source frame beyond the retained horizon")
    return tuple(saved)


def _path(packet):
    r=Reader(packet)
    tag=r.number(1)
    require(tag in (0,1),"invalid slot Patricia opening")
    if tag==0:
        result=pat.Path(None,None,())
    else:
        key=r.number(32)
        head=pat.Head(r.number(8),r.number(8),r.take(32))
        length=r.number(2)
        require(length<=256,"oversized Patricia key path")
        result=pat.Path(key,head,tuple((r.number(1),r.take(32)) for _ in range(length)))
    r.done()
    return result


def _nested(ref,lo,hi,last,packet):
    r=Reader(packet)
    stack=[ref] if ref is not None and lo<hi else []
    out=[]
    while stack:
        node=stack.pop()
        if node.last<lo or node.first>=hi:
            continue
        if node.count==1:
            raw=r.take(r.number(4))
            require(hist.atom(node.first,TreeHash.leaf(raw))==node,"different original record in the historical group")
            out.append((node.first,raw))
        else:
            left,right=slots.reference(r),slots.reference(r)
            require(hist.join(left,right)==node,"different source group or slot fork")
            if last:
                stack.append(right if right.first<hi else left)
            else:
                stack.extend((right,left))
    r.done()
    return tuple(out)


def read(source,tip,request,packet):
    """tip came from prior transition checks or replay; both actual old raw and native auxiliary pins are checked."""
    require(type(request) in (list,tuple) and len(request)==8,"invalid historical slot request")
    e,size,raw,name,lo,hi,last,aux=request
    v=caps.decode(packet)
    require(tip.scope==source.scope and type(v) is list and len(v)==8 and v[0]==b"OSquery1" and uint(e) and e<=tip.view.epoch
            and uint(size) and uint(lo) and uint(hi) and lo<=hi<=size and type(last) is bool and digest(raw),
            "invalid old slot read or bounds")
    _,source_path,old_view,issued_path,raw_link,directory,fields,posting=v
    pins,_,_=source.pins((e,),source_path)
    pin=pins[e]
    if e==tip.view.epoch or e==0:
        require(old_view==b"" and issued_path==[],"unnecessary original checkpoint")
        view=tip.view if e else genesis(source).view
    else:
        view=View.parse(old_view)
        verify_inclusion(tip.view.epoch,e-1,issued(source.scope,view),tip.history,tuple(issued_path))
    require(view.source_pin()==pin.underlying() and pin.aux==aux and size<=view.size,
            "different old original publication, auxiliary root or per-key routing epoch")
    verify_consistency(size,view.size,raw,view.raw,tuple(raw_link))
    key=route(name)
    head=_path(directory).open(view.mapping,key)
    r=Reader(fields)
    summary=None
    if head is not None:
        summary=slots.reference(r)
        require(summary.last<view.size and slots.named_head(source.scope,key,summary,r.take(32))==head,
                "mismatched native query head")
    r.done()
    return _nested(summary,lo,hi,last,posting)


def cold_read(kind,trust,image,host,receipt,signed,notes,packets,request,proof,*,normalized=None,expected=None,through=None):
    source=Source.cold(kind,trust,image,host,receipt,signed,notes,normalized=normalized)
    if through is None:
        through=source.epochs if expected is None else expected.view.epoch
    tip=replay(source,packets,expected=expected,through=through)
    return read(source,tip,request,proof)


class Publisher:
    def __init__(self,source,catalogue,tree,raw):
        self.source,self.catalogue,self.tree,self.raw=source,catalogue,tree,raw
        self.map=joint.JointDirectory()
        self.keys,self.cells,self.postings={},{},{}
        self.key_sides={}
        self.history=Directory(TreeHash,True)
        self.checkpoints=[genesis(source)]
        self.map_roots=[None]
        self.packets=[]
        self.lock=RLock()

    def publish(self,manifest,handles):
        """Keep historical native subtrees for answering; only original descriptors enter the verified transition."""
        with self.lock:
            return self._publish(manifest,handles)

    def _publish(self,manifest,handles):
        source=self.source
        old=self.checkpoints[-1]
        e=old.view.epoch+1
        require(e<=source.epochs and type(manifest) is Manifest and manifest.base==old.view.size
                and manifest.policy==source.verified[0].policy,"nonconsecutive original manifest")
        src=source.frame_proof(e,self.catalogue,manifest)
        previous,current,rows=source.rows(e,src)
        handles=tuple(handles)
        require(old.view.source_pin()==previous.underlying() and current.size==manifest.base+manifest.count
                and manifest.rows==rows and tuple((k,v.ref) for k,v in handles)==rows,
                "producer handle differs from a certified source group")
        units=dict(handles)
        changes={}
        available={v.ref:v for v in units.values()}
        def combine(a,b):
            left=available.get(a) or self.postings.get(a)
            right=available.get(b) or self.postings.get(b)
            require(left is not None and right is not None,"publisher missing a historical native posting node")
            joined=hist.Node.branch(left,right)
            available[joined.ref]=joined
            return joined.ref
        access=slots.Access(archive=self.cells,join=combine)
        before=bytearray()
        heads={}
        for k,g in rows:
            prior=self.keys.get(k,slots.EMPTY)
            if prior.root is not None:
                before.extend(prior.wire())
            state=slots.append(prior,g,access)
            changes[k]=state
            heads[k]=state.head(source.scope,k)
        proof=bytearray()
        following=copy(self.map)
        if heads:
            joint.encode_cut(following.put_batch(heads),proof)
        peaks=bytearray()
        cursor=0
        for w in aligned_widths(0,e-1):
            peaks.extend(self.history.at(e-1).subroot(cursor,w))
            cursor+=w
        wire=caps.encode([b"OSstep01",e,src,bytes(proof),bytes(before),access.finish(),bytes(peaks)])
        view=View(*current.underlying(),following.root)
        new=Checkpoint(source.scope,view,_history(source.scope,old,view,bytes(peaks)))
        advance(source,old,wire,expected=new,old_aux=previous.aux,new_aux=current.aux)
        access.store()
        self.postings.update(available)
        self.map=following
        self.keys.update(changes)
        for k,s in changes.items():
            self.key_sides[heads[k]]=s.root,s.side()
        self.history.append_leaf(issued(source.scope,view))
        require(self.history.root()==new.history,"different publication history at the sender")
        self.map_roots.append(following.node)
        self.checkpoints.append(new)
        self.packets.append(wire)
        return new,wire,dict(reads=access.reads,writes=access.writes,joins=access.joins,pushes=access.pushes,pops=access.pops,
                             patricia=len(proof),old_keys=len(before),old_cells=len(access.out),history=len(peaks),wire=len(wire))

    def prove(self,request,*,through=None):
        with self.lock:
            return self._prove(request,len(self.checkpoints)-1 if through is None else through)

    def _prove(self,request,through):
        e,size,_,name,lo,hi,last,_=request
        require(uint(through) and through<len(self.checkpoints) and uint(e) and e<=through,
                "unavailable historical slot cover")
        tip=self.checkpoints[through]
        view=self.checkpoints[e].view
        old,path=(b"",[]) if e in (0,tip.view.epoch) else (
            view.wire(),list(inclusion_path(self.history.at(tip.view.epoch),e-1)))
        raw=list(consistency_path(self.tree.at(view.size),size))
        archive=joint.JointDirectory()
        archive.node=self.map_roots[e]
        k=route(name)
        opened=archive.open(k)
        fields=bytearray()
        posting=bytearray()
        if opened.occupant==k:
            ref,side=self.key_sides[opened.head]
            fields.extend(ref.encode()+side)
            if lo<hi:
                proof=hist.prove([self.postings[ref]],lo,hi,last)
                values=iter(hist.read((ref,),lo,hi,last,proof))
                for part in proof:
                    if type(part) is tuple:
                        posting.extend(part[0].encode()+part[1].encode())
                    else:
                        pos,leaf=next(values)
                        body=self.raw[pos]
                        require(TreeHash.leaf(body)==leaf,"stored body differs from original native posting")
                        posting.extend(pack(">I",len(body))+body)
        return caps.encode([b"OSquery1",self.source.view_proof(e,self.catalogue),old,path,raw,
                            opened.encode(),bytes(fields),bytes(posting)])
