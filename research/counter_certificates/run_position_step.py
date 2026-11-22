"""A root-only transition for an original issued frame and a previously accepted run-coordinate checkpoint."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from flat_sorted_source import Cut
import joint_binary_map as joint
from monotone_graph import Reader
from nested_binary_control import parse_cut
import nested_postings as hist
from packed_digit_runs import require
import rfc_source_batch as rfc
from run_position_index import BAG,RUN,public_head
from run_position_projection import open_group,reveal
from run_position_source import ORIGIN,cut_leaf
from shared_manifest_source import stored_frame
import checkpoint_manifest as manifests
import single_posting_merkle as pat


WIDTH=1+56+56+32


def reference(r):
    value=hist.Ref(r.number(8),r.number(8),r.number(8),r.take(32))
    value.encode()
    return value


def run(a,b):
    require(0<=a<=b<2**64-1,'invalid live original run')
    return hist.Ref(a,b,b-a+1,RUN)


@dataclass(frozen=True,slots=True)
class Live:
    start:int
    end:int
    closed:bytes


class Access:
    def __init__(self,archive=None,packet=b''):
        self.archive=archive
        self.reader=Reader(packet)
        self.local={}
        self.out=bytearray()
        self.reads=0
        self.writes=0

    def cell(self,address):
        if address not in self.local:
            item=self.reader.take(WIDTH) if self.archive is None else self.archive[address]
            require(sha256(b'RCcell01'+item).digest()==address,'wrong old authenticated skew cell')
            if self.archive is not None:self.out.extend(item)
            self.local[address]=item
            self.reads+=1
        r=Reader(self.local[address])
        rank,chunk,agg,previous=r.number(1),reference(r),reference(r),r.take(32)
        r.done()
        require(rank<64,'excess skew rank')
        return rank,chunk,agg,previous

    def save(self,rank,chunk,aggregate,previous):
        body=bytes([rank])+chunk.encode()+aggregate.encode()+previous
        address=sha256(b'RCcell01'+body).digest()
        self.local[address]=body
        self.writes+=1
        return address

    def finish(self):
        self.reader.done()
        if self.archive is not None:self.archive.update(self.local)
        return bytes(self.out)


def head(live,access):
    tail=run(live.start,live.end)
    aggregate=tail if live.closed==BAG else hist.join(access.cell(live.closed)[2],tail)
    side=sha256(b'RClive01'+pack('>Q',live.start)+live.closed).digest()
    return public_head(aggregate,side)


def append(live,a,b,access):
    if live is None:return Live(a,b,BAG)
    require(live.end<a,'overlapping new source runs')
    if live.end+1==a:return Live(live.start,b,live.closed)
    prev=live.closed
    chunk=run(live.start,live.end)
    rank=0
    if prev!=BAG:
        recent,tail,_,back=access.cell(prev)
        if back!=BAG:
            older,prior,_,previous=access.cell(back)
            if recent==older:
                rank=recent+1
                chunk=hist.join(hist.join(prior,tail),chunk)
                prev=previous
    aggregate=chunk if prev==BAG else hist.join(access.cell(prev)[2],chunk)
    return Live(a,b,access.save(rank,chunk,aggregate,prev))


@dataclass(frozen=True,slots=True)
class Root:
    cut:Cut
    catalogue:bytes


GENESIS=Root(ORIGIN,TreeHash.empty)


def advance(original,old,packet):
    fields=caps.decode(packet)
    require(type(fields) is list and len(fields)==8 and fields[0]==b'RCstep01','wrong coordinate transition')
    _,epoch,source,projection,opening,states,cells,peaks=fields
    require(old.cut.epoch+1==epoch,'wrong coordinate transition sequence')
    before,after,rows=original.rows(epoch,source)
    require(before.underlying()==(old.cut.epoch,old.cut.size,old.cut.raw,old.cut.chain),'different preceding original cutoff')
    a,r,access=Reader(states),Reader(projection),Access(packet=cells)
    changes={}
    if rows:
        base,known=parse_cut(opening)
        require((base.digest if base is not None else pat.EMPTY)==old.cut.digest,'wrong prior coordinate dictionary')
    else:
        require(not opening,'unexpected old map opening')
        base,known=None,{}
    count=old.cut.count
    for k,ref in rows:
        require(k not in changes and before.size<=ref.first<=ref.last<after.size,'duplicate or misplaced original group')
        prev=known.get(k)
        if prev is None:live=None
        else:
            live=Live(a.number(8),prev.last-1,a.take(32))
            require(head(live,access)==prev,'wrong old coordinate key frontier')
        for start,end in open_group(ref,r):live=append(live,start,end,access)
        count+=ref.count
        changes[k]=pat.leaf(k,head(live,access))
    a.done()
    r.done()
    access.finish()
    keys=sorted(changes)
    root=joint.merge(base,keys,[changes[k] for k in keys],0,len(keys)).digest if keys else old.cut.digest
    cut=Cut(epoch,after.size,after.raw,after.chain,count,root)
    require(type(peaks) is bytes and len(peaks)==32*old.cut.epoch.bit_count(),'unopened old coordinate catalogue')
    previous=tuple(peaks[j:j+32] for j in range(0,len(peaks),32))
    history=rfc.append(old.cut.epoch,old.catalogue,previous,1,rfc.phase(old.cut.epoch,1),(cut_leaf(cut),))
    return Root(cut,history)


def transcript(s,original,material):
    states={}
    cells={}
    trees=material.store.directories
    root=GENESIS
    result=[]
    for epoch,cut in enumerate(material.cuts[1:],1):
        before=material.cuts[epoch-1]
        header,nodes=stored_frame(s,epoch-1,before.size,cut.size,rows=True)
        manifest=manifests.Manifest(s.trust.policy,before.size,header.count,header.tiles,tuple((k,n.ref) for k,n in nodes))
        src=original.frame_proof(epoch,s.catalogues[original.kind],manifest)
        keys=sorted(k for k,_ in nodes)
        proof=bytearray()
        if keys:joint.encode_cut(joint.old_cut(trees[epoch-1],keys,0,len(keys)),proof)
        prior=bytearray()
        projection=bytearray()
        access=Access(archive=cells)
        for (k,node),(route,group) in zip(nodes,material.units[epoch-1],strict=True):
            require(k==route,'wrong original key order')
            live=states.get(k)
            if live:
                prior.extend(pack('>Q',live.start)+live.closed)
                head(live,access)
            for a,b in group:live=append(live,a,b,access)
            states[k]=live
            head(live,access)
            projection.extend(reveal(node))
        old_peaks=[]
        pos=0
        for width in rfc.aligned_widths(0,epoch-1):
            old_peaks.append(material.catalogue.at(epoch-1).subroot(pos,width))
            pos+=width
        old_cells=access.finish()
        packet=caps.encode([b'RCstep01',epoch,src,bytes(projection),bytes(proof),bytes(prior),old_cells,b''.join(old_peaks)])
        root=advance(original,root,packet)
        assert root==Root(cut,material.catalogue.at(epoch).root)
        result.append((packet,dict(source_bytes=len(caps.encode(src)),projection=len(projection),map_bytes=len(proof),
                    key_frontiers=len(prior),historical_cells=len(old_cells),catalogue_bytes=32*len(old_peaks),
                    old_cell_count=access.reads,new_cell_count=access.writes,original_groups=len(nodes))))
    return result
