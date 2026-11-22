"""Serve historical queries from source-authenticated indivisible occurrence groups and original issued roots."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from functools import cached_property
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from alphabetic_group_history import History
import alphabetic_layout_menu as layout_menu
import binary_historical_control as binary
from checkpoint_buffer import compact_ref
from checkpoint_service import State
from compact_manifest_projection import natural
from ct_balance_log import route
from ct_cold_disclosure import TreeHash, visit
from ct_semantic_index import varint, verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
from monotone_graph import Reader, field
import nested_postings as hist
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
from rank_page_cover import Directory
from rank_source_windows import original_queries
import registered_rows as groups
import shared_issuance_cover as issued
import shared_manifest_source as source
from shared_window_service import checked_requests,release
from vindex_history import digest, uint
from rfc_source_batch import aligned_widths
import weighted_group_dictionary as weighted_keys


def entry(key,ref):
    return TreeHash.leaf(b"ASentry1"+key.to_bytes(32,"big")+ref.encode())


def _posting_join(a,b):
    return hist.Node.branch(a[0],b[0]),max(a[1],b[1])+1


class Publisher:
    def __init__(self,s,*,minimize_menu=False,first=0,stop=None,entering_chain=None):
        self.policy=s.trust.policy
        self.minimize_menu=minimize_menu
        self.frames=[]
        histories={}
        self.group_sizes=Counter()
        self.fork_heights=Counter()
        def merge(a,b):
            result=_posting_join(a,b)
            self.fork_heights[result[1]]+=1
            return result
        views=s.views["ordinary"]
        stop=len(views)-1 if stop is None else stop
        require(uint(first) and uint(stop) and first<=stop<len(views),"unavailable original source range")
        self.first,self.stop,self.base=first,stop,views[first].size
        empty=sha256(b"CPCHAIN0").digest()
        if entering_chain is None:
            entering_chain=s.ordinary.states[first].vm if first else empty
        require(digest(entering_chain) and (first or entering_chain==empty),"different source range genesis")
        self.entering_chain=chain=entering_chain
        for i in range(first,stop):
            a,b=views[i:i+2]
            header,rows=source.stored_frame(s,i,a.size,b.size,rows=True)
            self.frames.append(pack(">II",header.count,header.groups)+b"".join(header.tiles)+
                               b"".join(k.to_bytes(32,"big")+compact_ref(node.ref) for k,node in rows))
            chain=sha256(b"CPCHAIN1"+chain+header.statement).digest()
            for key,node in rows:
                if key not in histories:
                    histories[key]=History(merge)
                self.group_sizes[node.ref.count]+=1
                height=(node.ref.count-1).bit_length()
                histories[key].append((node,height),height)
        finished={k:h.root() for k,h in histories.items()}
        self.roots={k:x[0] for k,x in finished.items()}
        self.heights={k:x[1] for k,x in finished.items()}
        self.keys=tuple(sorted(histories))
        self.directory=Directory(TreeHash,True)
        weighted=[]
        for k in self.keys:
            value=entry(k,self.roots[k].ref)
            self.directory.append_leaf(value)
            weighted.append((value,self.heights[k]))
        self.weighted=weighted_keys.tree(weighted)
        self.size,self.raw,self.chain=views[stop].size,views[stop].raw,chain
        self.graft_hashes=sum(h.joins+h.publication_joins for h in histories.values())

    @cached_property
    def menu(self):
        heights=[3*self.heights[k]+3 for k in self.keys]
        leaves=[entry(k,self.roots[k].ref) for k in self.keys]
        if not self.minimize_menu or not self.keys:
            return layout_menu.Catalogue(leaves,heights)
        from weighted_occurrence_profile import canonical,positive_parts
        hist=Counter()
        for size,count in self.group_sizes.items():
            for level,amount in canonical(size)[1]:
                hist[level]+=amount*count
        for h,count in self.fork_heights.items():
            for d in range(3):
                hist[1+3*h-d]+=count
        for h in heights:
            hist[h]+=1
            hist[h-1]+=1
        population=sum(k*v for k,v in self.group_sizes.items())
        return layout_menu.Catalogue(leaves,heights,base=positive_parts(hist),positions=population)

    def job(self,certified,*,weighted=False,menu=False):
        require(self.first==0 and 1<=len(certified)<=2,"a static source proof requires genesis and native origins")
        version=b"3" if menu else b"2" if weighted else b"1"
        claim=b"ASclaim"+version+self.policy+pack(">QI",self.size,len(self.frames))+self.chain+self.raw
        claim+=pack(">Q",len(self.keys))+self.directory.root()
        if weighted or menu:
            claim+=weighted_keys.root(self.weighted)
        if menu:
            claim+=pack(">I",len(self.menu.ids))+self.menu.tree.root()
        claim+=bytes([len(certified)])
        ids=b"".join(image+sha256(journal).digest() for image,journal in certified)
        job=b"ASinput"+version+self.policy+bytes([len(certified)])+b"".join(image+field(journal) for image,journal in certified)
        return job+pack(">I",len(self.frames))+b"".join(self.frames)+(self.menu.witness() if menu else b""),claim+ids

    def range_claim(self):
        require(self.first<self.stop,"empty source range")
        initial=pack(">IQ",self.first,self.base)+self.entering_chain
        terminal=pack(">IQ",self.stop,self.size)+self.chain
        return (b"ARclaim1"+self.policy+initial+terminal+pack(">Q",len(self.keys))+self.directory.root()
                +weighted_keys.root(self.weighted))

    def range_job(self):
        initial=pack(">IQ",self.first,self.base)+self.entering_chain
        rows=[]
        base=self.base
        for frame in self.frames:
            count=int.from_bytes(frame[:4],"big")
            pieces=len(aligned_widths(base,base+count))
            edge=8+32*pieces
            forest=sha256(b"CPRAWS01"+pack(">I",pieces)+frame[8:edge]).digest()
            rows.append(frame[:8]+forest+frame[edge:])
            base+=count
        require(base==self.size,"disconnected stored source frames")
        return b"ARinput1"+self.policy+initial+pack(">I",len(rows))+b"".join(rows),self.range_claim()

    def opening(self,wanted,*,weighted=False,layout_index=None):
        q=sorted(set(wanted))
        places=set()
        for key in q:
            j=bisect_left(self.keys,key)
            if j<len(self.keys) and self.keys[j]==key:
                places.add(j)
            else:
                if j:
                    places.add(j-1)
                if j<len(self.keys):
                    places.add(j)
        out=bytearray(varint(len(places)))
        ordinal={k:i for i,k in enumerate(q)}
        pos=sorted(places)
        last=-1
        for j in pos:
            k=self.keys[j]
            out.extend(varint(j-last-1))
            last=j
            if k in ordinal:
                out.extend(b"\x00"+varint(ordinal[k]))
            else:
                out.extend(b"\x01"+k.to_bytes(32,"big")+compact_ref(self.roots[k].ref))
        if weighted or layout_index is not None:
            tree=self.weighted if layout_index is None else self.menu.at(layout_index)
            out.extend(weighted_keys.prove(tree,pos))
        elif pos:
            cut=self.directory.at(len(self.keys))
            visit(len(self.keys),[(p,p+1) for p in pos],lambda a,w:out.extend(cut.subroot(a,w)),
                  lambda i:None,lambda a,b:None)
        return bytes(out)


def directory_read(total,root,wanted,proof,*,weighted=False,verify_root=None):
    routes=sorted(set(wanted))
    lookup=set(routes)
    r=Reader(proof)
    count=natural(r)
    require(count<=min(total,len(proof)),"invalid number of alphabetical directory leaves")
    pos,keys,guards=[],[],{}
    p=-1
    for _ in range(count):
        p+=natural(r)+1
        mode=r.number(1)
        if mode==0:
            i=natural(r)
            require(i<len(routes),"unknown requested native key")
            k=routes[i]
        else:
            require(mode==1,"unknown directory leaf")
            k=r.number(32)
            require(k not in lookup,"missing requested occurrence descriptor")
            guards[k]=source._ref(r)
        require(p<total and (not keys or keys[-1]<k),"out-of-order native dictionary proof")
        pos.append(p)
        keys.append(k)
    present=set(keys)&lookup
    for k in routes:
        if k not in present:
            i=bisect_left(keys,k)
            a=pos[i-1] if i else -1
            b=pos[i] if i<len(pos) else total
            require(a+1==b,"unproved ordered-key gap")
    def match(value):
        if verify_root is not None:
            verify_root(value)
        else:
            require(value==root,"different certified alphabetic directory")
    if not total:
        match(TreeHash.empty)
    def bind(actual):
        if pos:
            def leaf(i):
                k=keys[bisect_left(pos,i)]
                ref=actual[k.to_bytes(32,"big")][0] if k in present else guards[k]
                return entry(k,ref)
            got=(weighted_keys.read(total,pos,r,leaf) if weighted else
                 visit(total,[(i,i+1) for i in pos],lambda a,w:r.take(32),leaf,TreeHash.join))
            match(got)
        r.done()
    return present,bind


@dataclass(frozen=True)
class Verified:
    native:object
    size:int
    raw:bytes
    count:int
    directory:bytes
    weighted:bytes | None=None
    menus:int=0
    menu_root:bytes | None=None


def join_claims(kind,trust,prior_image,prior,claim,signed,notes):
    """Called on a journal checked with the locally approved outer image."""
    r=Reader(claim)
    tag=r.take(8)
    require(tag in (b"ASclaim1",b"ASclaim2",b"ASclaim3") and r.take(32)==trust.policy,"different source projection or policy")
    size,epochs,chain,raw,count,root=r.number(8),r.number(4),r.take(32),r.take(32),r.number(8),r.take(32)
    weighted=r.take(32) if tag!=b"ASclaim1" else None
    menus,mroot=(r.number(4),r.take(32)) if tag==b"ASclaim3" else (0,None)
    nclaims=r.number(1)
    require(1<=nclaims<=2,"invalid prior image list")
    auth=[(r.take(32),r.take(32)) for _ in range(nclaims)]
    r.done()
    require((bytes.fromhex(prior_image),sha256(prior).digest()) in auth,"different native issuance receipt")
    p=trust.rules()
    r=Reader(prior)
    require(kind in ("ordinary","grouped") and trust.parts[2]==2 and
            r.take(8)==(b"BIclaim1" if kind=="ordinary" else b"BGclaim2") and r.take(2)==bytes((2,p.bits))
            and r.take(32)==p.scope and r.take(32)==trust.raw_image,"wrong original source or issuance grammar")
    if kind=="ordinary":
        old,end=binary.Endpoint.parse(r),binary.Endpoint.parse(r)
        require(old==binary.genesis(p) and (end.state.size,end.state.raw,end.vm)==(size,raw,chain),
                "disconnected original BI history")
    else:
        old,end=groups.State.parse(r),groups.State.parse(r)
        require(old==groups.genesis(p) and (end.cut.size,end.cut.raw,end.cut.continuation)==(size,raw,chain),
                "disconnected original BG2 history")
    r.done()
    require(0<epochs==end.index<p.stride,"different source calendar")
    signed_n,signed_h=signed_link(trust.origin,signed,SimpleNamespace(size=size,raw=raw),notes)
    native=(p,end,signed_n,signed_h) if kind=="ordinary" else groups.VerifiedGroupSource(p,end,signed_n,signed_h)
    return Verified(native,size,raw,count,root,weighted,menus,mroot)


def _known_mapping(requests,epoch):
    values={q[7] for q in requests if q[0]==epoch}
    require(len(values)<=1 and all(map(digest,values)),"conflicting held terminal mappings")
    return next(iter(values),None)


def compact_claim(kind,native,requests):
    state=native[1]
    known=_known_mapping(requests,state.index)
    mapping=state.state.mapping if kind=="ordinary" else state.root
    require(known is None or known==mapping,"changed held end of the native history")
    body=b"ASold001"+(mapping if known is None else b"")+state.history
    if kind=="grouped":
        c=state.cut
        body+=varint(c.events)+varint(c.rows)+c.journal+c.tape
    return body


def expand_claim(kind,trust,requests,compact,claim):
    require(kind in ("ordinary","grouped"),"unknown original source format")
    r=Reader(claim)
    require(r.take(8) in (b"ASclaim1",b"ASclaim2",b"ASclaim3") and r.take(32)==trust.policy,"wrong alphabetic source")
    size,epoch,chain,raw=r.number(8),r.number(4),r.take(32),r.take(32)
    return expand_endpoint(kind,trust,requests,compact,size,epoch,chain,raw)


def expand_endpoint(kind,trust,requests,compact,size,epoch,chain,raw):
    require(kind in ("ordinary","grouped"),"unknown original source format")
    p=trust.rules()
    b=Reader(compact)
    require(b.take(8)==b"ASold001","incorrect compact native issuance")
    root=_known_mapping(requests,epoch)
    if root is None:
        root=b.take(32)
    history=b.take(32)
    if kind=="ordinary":
        tag,old=b"BIclaim1",binary.genesis(p)
        end=binary.Endpoint(epoch,State(size,raw,root),chain,history)
    else:
        tag,old=b"BGclaim2",groups.genesis(p)
        cut=groups.Cut(size,natural(b),natural(b),raw,chain,b.take(32),b.take(32))
        end=groups.State(epoch,root,cut,history)
    b.done()
    return tag+bytes((2,p.bits))+p.scope+trust.raw_image+old.wire()+end.wire()


def history_proof(cut,records,archive,q,pins,tariff):
    forests={k:([archive.roots[int.from_bytes(k,"big")]] if int.from_bytes(k,"big") in archive.roots else []) for k in q}
    wanted={k:joint.batch_positions(forests[k],windows) for k,windows in q.items()}
    return inferred.encode(cut,forests,q,wanted,pins,records,tariff,derive_roots=True,bulk=True)


def build_proof(cut,records,archive,q,pins,tariff,weighted,layout_index=None):
    keys=[int.from_bytes(k,"big") for k in q]
    body,price=history_proof(cut,records,archive,q,pins,tariff)
    directory=archive.opening(keys,weighted=weighted,layout_index=layout_index)
    if layout_index is not None:
        opening=archive.menu.opening(layout_index)
        if not q and archive.keys:
            opening=[*opening,weighted_keys.root(archive.menu.at(layout_index))]
        directory=[opening,directory]
    return directory,body,price


def build(s,archive,kind,requests,tariff=joint.Tariff(),*,weighted=False,layout_index=None):
    q,pins=original_queries(requests,archive.size,archive.raw)
    directory,body,price=build_proof(s.tree.at(archive.size),s.raw,archive,q,pins,tariff,weighted,layout_index)
    tag=b"ASquery3" if layout_index is not None else b"ASquery2" if weighted else b"ASquery1"
    return [tag,s.catalogues[kind].prove(sorted({r[0] for r in requests})),
            directory,body],price


def read_proof(size,count,root,qs,pins,directory,proof,weighted,verify_root=None):
    present,bind=directory_read(count,root,(int.from_bytes(k,"big") for k in qs),directory,
                                weighted=weighted,verify_root=verify_root)
    roots={k:([None] if int.from_bytes(k,"big") in present else []) for k in qs}
    return inferred.read(size,roots,qs,pins,proof,bind_roots=bind)


def _positive_params(kind,native,views,size,raw,requests):
    original=checked_requests(kind,requests,native,views)
    held={size:raw}
    for view in views.values():
        n,r,_=release(kind,view)
        held[n]=r
    pins={size:raw}
    for n,value in original.items():
        if n in held:
            require(held[n]==value,"different independently authenticated raw head")
        else:
            pins[n]=value
    wanted={}
    for _,_,_,name,lo,hi,_,_ in requests:
        require(hi==lo+1,"positive certificate needs single-position windows")
        wanted.setdefault(route(name),set()).add(lo)
    return {k:sorted(v) for k,v in wanted.items()},pins


def build_positive(s,archive,kind,requests,*,weighted=False,layout_index=None):
    import positive_group_opening as positive
    ids=sorted({r[0] for r in requests})
    views={i:s.views[kind][i] for i in ids}
    wanted,pins=_positive_params(kind,s.sources[kind],views,archive.size,archive.raw,requests)
    require(wanted,"no positive record to authenticate")
    cut=s.tree.at(archive.size)
    links=bytearray()
    joint._raw_packet(cut,joint._params(cut.n,pins),(),pins,links)
    edge,post,values=positive.prove(archive,wanted,s.raw,weighted=weighted, index=layout_index)
    if layout_index is not None:
        edge=[archive.menu.opening(layout_index),edge]
    version=b"3" if layout_index is not None else b"2" if weighted else b"1"
    return [b"ASposit"+version,s.catalogues[kind].prove(ids),edge,post,values,bytes(links)]


def read_positive(kind,verified,requests,packet):
    import positive_group_opening as positive
    require(len(packet)==6 and packet[0] in (b"ASposit1",b"ASposit2",b"ASposit3"),"wrong positive source proof")
    tag,issuance,edge,post,values,bridges=packet
    views=issued.verify(verified.native,sorted({r[0] for r in requests}),issuance)
    wanted,pins=_positive_params(kind,verified.native,views,verified.size,verified.raw,requests)
    require(wanted,"empty positive session")
    r=Reader(bridges)
    used=joint._read_raw(verified.size,joint._params(verified.size,pins),(),pins,{},r)
    r.done()
    weighted=tag!=b"ASposit1"
    root=verified.weighted if weighted else verified.directory
    require(not weighted or root is not None,"uncertified weighted layout")
    check=None
    if tag==b"ASposit3":
        require(verified.menus and type(edge) is list and len(edge)==2,"missing source layout membership")
        opening,edge=edge
        check=lambda value:layout_menu.check(verified.menu_root,verified.menus,opening,value)
    table=positive.read(verified.count,root,wanted,[edge,post,values],weighted=weighted,verify_root=check)
    return tuple(((q[4],table[q[4]]),) for q in requests),dict(raw_prefix_hashes=used)


def read(kind,verified,requests,packet):
    if type(packet) is list and packet and packet[0] in (b"ASsplit2",b"ASsplit3"):
        from alphabetic_mixed_windows import read as mixed_read
        return mixed_read(kind,verified,requests,packet)
    if type(packet) is list and packet and packet[0] in (b"ASposit1",b"ASposit2",b"ASposit3"):
        return read_positive(kind,verified,requests,packet)
    require(type(packet) is list and len(packet)==4 and packet[0] in (b"ASquery1",b"ASquery2",b"ASquery3"),"invalid alphabetic historical query")
    _,certificate,directory,proof=packet
    weighted=packet[0]!=b"ASquery1"
    require(not weighted or verified.weighted is not None,"unapproved alphabetic key tree")
    views=issued.verify(verified.native,sorted({r[0] for r in requests}),certificate)
    checked_requests(kind,requests,verified.native,views)
    qs,pins=original_queries(requests,verified.size,verified.raw)
    root=verified.weighted if weighted else verified.directory
    check=None
    if packet[0]==b"ASquery3":
        require(verified.menus>0 and type(directory) is list and len(directory)==2,"missing certified source layout")
        opening,directory=directory
        if not qs and verified.count:
            require(type(opening) is list and len(opening)==3 and digest(opening[2]),"missing unqueried layout digest")
            layout_menu.check(verified.menu_root,verified.menus,opening[:2],opening[2])
        check=lambda value:layout_menu.check(verified.menu_root,verified.menus,opening,value)
    answers,stats=read_proof(verified.size,verified.count,root,qs,pins,directory,proof,weighted,check)
    return tuple(answers[route(k).to_bytes(32,"big"),n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in requests),stats


def cold(kind,trust,outer_image,prior_image,host,notes,requests,context,body):
    value=caps.decode(context)
    require(type(value) is list and len(value)==3 and all(type(x) is bytes for x in value[:2]),
            "invalid historical source context")
    proof,prior,signed=value
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"alphabetic.receipt"
        path.write_bytes(proof)
        journal=verified_journal(host,outer_image,path)
    if prior[:8]==b"ASold001":
        prior=expand_claim(kind,trust,requests,prior,journal)
    return read(kind,join_claims(kind,trust,prior_image,prior,journal,signed,notes),requests,body)
