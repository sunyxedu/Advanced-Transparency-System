"""Issue the same selective GK geometry and anonymous sparse residuals using only a genuine registered dual-source parent."""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack
from types import SimpleNamespace

from checkpoint_buffer import compact_ref
from checkpoint_manifest import Manifest
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import dual_issuer_views as dual
import external_prefix_caps as caps
import geometry_margin_source as geom
import nested_postings as np
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import inclusion_path
from rfc_source_batch import aligned_widths,fold,push_aligned
from shared_manifest_source import stored_frame


AREA=Path('tmp/direct-geometry-source-2026-11-23')
APPROVED='f24f879dabc52788e8945bea9d8ff7e91ea76d5096e174de8b483277f07f23ea'


def binding(trust,images):
    return sha256(b'GDtrust01'+bytes.fromhex(dual.APPROVED)+trust.raw_image+trust.policy+trust.rules().scope+
                  dual.trust_digest(trust,images)).digest()


@dataclass(frozen=True)
class Source:
    bind:bytes
    epochs:int
    size:int
    raw:bytes
    views:bytes
    covered:int
    frames:bytes

    @property
    def original_margins(self):
        return None

    def journal(self):
        return b'GDclaim1'+self.bind+pack('>IQ',self.epochs,self.size)+self.raw+self.views+pack('>I',self.covered)+self.frames


def authorise(trust,images,host,receipt,signed,notes):
    j=verified_journal(host,APPROVED,receipt);contract=binding(trust,images)
    require(len(j)==152 and j[:40]==b'GDclaim1'+contract,'incorrect original source or dual-view issuer')
    e,n=unpack('>IQ',j[40:52]);t=int.from_bytes(j[116:120],'big')
    require(0<=t<=e<=n and 0<e<trust.rules().stride,'invalid original source extent')
    s=Source(contract,e,n,j[52:84],j[84:116],t,j[120:])
    signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=s.raw),notes);return s


def source_rows(base,width,groups,offset):
    """Serialize only compulsory NP-tree refinements; form true residual columns via sparse endpoints."""
    geometry=[];wire=bytearray();diff=Counter();types=Counter();edits=0;expansions=0;offsets={};seen=set()
    def add(a,b,lo,hi):
        nonlocal edits
        a=max(a,lo);b=min(b,hi)
        if a<b:diff[a-base]+=1;diff[b-base]-=1;edits+=2
    def open_node(node,lo,hi):
        nonlocal expansions
        r=node.ref
        if r.count==r.last-r.first+1:add(r.first,r.last+1,lo,hi);return
        if r.count==2:add(r.first,r.first+1,lo,hi);add(r.last,r.last+1,lo,hi);return
        require(node.children is not None,'absent original ambiguous child')
        l,h=node.children;require(l.ref.count==split_size(r.count) and np.join(l.ref,h.ref)==r,'different genuine sparse child')
        offsets.setdefault('refinement',offset+len(wire));wire.extend(compact_ref(l.ref)+compact_ref(h.ref));expansions+=1
        open_node(l,lo,hi);open_node(h,lo,hi)
    for k,node in groups:
        key=k.to_bytes(32,'big');r=node.ref;require(k not in seen and base<=r.first<=r.last<base+width,'invalid original grouped input')
        seen.add(k);geometry.append((key,r.first,r.last,r.count));offsets.setdefault('route',offset+len(wire))
        wire.extend(key);offsets.setdefault('descriptor',offset+len(wire));wire.extend(compact_ref(r))
        if r.count>2 and r.count<r.last-r.first+1:
            types[r.first+1-base,r.last-base,r.count-2]+=1;open_node(node,r.first+1,r.last)
    runs=[];start=live=0
    for p,d in sorted(diff.items()):
        if not d:continue
        if live:runs.append((start,p,live))
        live+=d;start=p;require(live>=0,'negative sparse residual')
    require(live==0,'incomplete residual differences');kinds=tuple((*abc,m) for abc,m in sorted(types.items()))
    geom.residual_hashes(width,runs,kinds)
    return bytes(wire),geometry,tuple(runs),kinds,offsets,dict(sparse_expansions=expansions,endpoint_operations=edits,
        distinct_endpoints=len(diff),residual_runs=len(runs),unknown_classes=len(kinds),source_groups=len(groups))


def construct(trust,images,dy,stop,headers,geometry_loader,bi_hist,bg_hist,view,old_path):
    require(dy[:72]==b'DYpair01'+bytes.fromhex(dual.APPROVED)+dual.trust_digest(trust,images),'wrong resolved original dual source')
    E,n=unpack('>QQ',dy[72:88]);require(0<=stop<=E<1<<32 and len(headers)==stop,'invalid covered prefix')
    job=bytearray(b'GDinput1'+bytes.fromhex(dual.APPROVED)+dy+trust.raw_image+trust.policy+trust.rules().scope+pack('>I',stop))
    offsets={};work=Counter();peaks=[];base=0;chain=sha256(b'CPCHAIN0').digest();frames=[]
    for e,head in enumerate(headers,1):
        groups=geometry_loader(e,base,base+head.count);job.extend(pack('>II',head.count,len(groups)))
        for w,h in zip(aligned_widths(base,base+head.count),head.tiles,strict=True):
            offsets.setdefault('raw-tile',len(job));job.extend(h);push_aligned(peaks,w,h);work['original_raw_tiles']+=1
        part,rows,runs,types,where,stats=source_rows(base,head.count,groups,len(job));work.update(stats);job.extend(part)
        for k,i in where.items():offsets.setdefault(k,i)
        statement=Manifest(trust.policy,base,head.count,tuple(head.tiles),tuple((k,v.ref) for k,v in groups)).statement()
        require(statement==head.statement,'different genuine normalized source groups')
        chain=sha256(b'CPCHAIN1'+chain+statement).digest();raw=fold(tuple(h for _,h in peaks))
        frames.append((base,head.count,rows,raw,runs,types));base+=head.count
    ar=geom.Archive.from_residual_frames(frames)
    if stop:
        require(sha256(b'DYroots1'+bi_hist+bg_hist).digest()==dy[152:] and view.state.size==base and view.state.raw==ar.frames[-1].raw and view.vm==chain,
                'original per-prefix BI/CARRY correspondence failed')
        offsets['native-catalogue']=len(job);job.extend(bi_hist+bg_hist);offsets['native-map']=len(job);job.extend(view.state.mapping)
        if old_path:offsets['old-inclusion']=len(job)
        job.extend(b''.join(old_path));work['original_BI_path_words']=len(old_path)
    expected=Source(binding(trust,images),E,n,dy[88:120],dy[120:152],stop,ar.catalogue.root())
    return bytes(job),expected,ar,frames,offsets,dict(work)


def original_job(source,dy,stop):
    views=source.views['ordinary'];E=int.from_bytes(dy[72:80],'big')
    require(0<=stop<=E and len(views)>stop and (not stop or (getattr(source.ordinary,'tapes',None) is not None and
            getattr(source.grouped,'group_nodes',None) is not None)),
            'need retained original flat source headers/groups, without raw replay')
    headers=[stored_frame(source,i,views[i].size,views[i+1].size,rows=False)[0] for i in range(stop)]
    def load(e,base,end):return stored_frame(source,e-1,base,end,rows=True)[1]
    old=source.ordinary.states[stop]
    return construct(source.trust,source.images,dy,stop,headers,load,source.sources['ordinary'][1].history,
        source.sources['grouped'][1].history,old,inclusion_path(source.ordinary.directory.at(E),stop-1) if stop else ())


def cold_sample(case,n,through=None):
    from check_online_slot_dictionary import infrastructure
    _,trust,bi,host,notes=infrastructure(case,'ordinary',Path('tmp'));images=dict(ordinary=bi,grouped=infrastructure(case,'grouped',Path('tmp'))[2])
    suffix='' if through is None else '-through-'+str(through);folder=AREA/(case+str(n)+suffix)
    return load_issued(folder,trust,images,host,notes)


def load_issued(folder,trust,images,host,notes):
    # This is a publisher fixture reader. The detached receipt verifier needs only its signed origin and requested openings.
    folder=Path(folder);signature,frames=caps.decode((folder/'sample').read_bytes())
    records=[(a,w,rows,h,tuple(map(tuple,runs)),tuple(map(tuple,types))) for a,w,rows,h,runs,types in frames]
    return SimpleNamespace(folder=folder,trust=trust,images=images,host=host,notes=notes,receipt=folder/'receipt',signed=signature,
        archive=geom.Archive.from_residual_frames(records),frames=records)


def issue(source,dy_receipt,folder,action,*,through=None,threads=12):
    """Prepare/execute/prove/verify using a caller's actual original native archive and already resolved DY receipt."""
    import json
    import subprocess
    from check_flat_sorted_source import env
    require(action in ('prepare','execute','prove','verify'),'invalid direct source action')
    folder=Path(folder);folder.mkdir(parents=True,exist_ok=True);dy_receipt=Path(dy_receipt)
    authority=dual.authorise(source.trust,source.images,source.host,dy_receipt,source.signature,source.notes)
    stop=authority.epochs if through is None else through
    wire,expected,archive,frames,offsets,work=original_job(source,authority.wire(),stop)
    receipt=folder/'receipt';public=folder/'expected';request=folder/'input'
    if action=='prepare':
        request.write_bytes(wire);public.write_bytes(expected.journal())
        (folder/'sample').write_bytes(caps.encode([source.signature,frames]))
        (folder/'work.json').write_text(json.dumps(work,indent=2)+'\n')
    else:
        require(request.read_bytes()==wire and public.read_bytes()==expected.journal(),'different prepared direct source')
    if action in ('execute','prove'):
        require((AREA/'guest.id').read_text().strip()==APPROVED,'different installed program')
        result=receipt if action=='prove' else folder/'executed';kind=['succinct'] if action=='prove' else []
        with (folder/(action+'.log')).open('w') as f:
            subprocess.run([source.host,action,AREA/'guest.bin',request,result,*kind,dy_receipt],env=env(Path('tmp'),threads),
                stdout=f,stderr=subprocess.STDOUT,check=True)
        if action=='execute':require(result.read_bytes()==expected.journal(),'wrong verified guest output')
    checked=None
    if action=='verify':
        checked=authorise(source.trust,source.images,source.host,receipt,source.signature,source.notes)
        require(checked==expected,'different authenticated sparse raw-source view')
        for e in range(stop+1):
            frame,path=archive.frame(e);geom.open_frame(checked,frame,path);geom.read_residual(frame,*archive.residuals[e])
        (folder/'receipt-verified.json').write_text(json.dumps(dict(epochs=checked.epochs,covered=checked.covered,
            frames=checked.frames.hex(),source_image=APPROVED,sha256=sha256(receipt.read_bytes()).hexdigest(),bytes=receipt.stat().st_size),
            indent=2)+'\n')
    return SimpleNamespace(receipt=receipt,parent_receipt=dy_receipt,authority=checked,expected=expected,archive=archive,
        frames=frames,offsets=offsets,work=work,signed=source.signature)
