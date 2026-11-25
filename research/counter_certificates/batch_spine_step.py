"""Build and independently receive a sparse extension between real original raw and batch-spine source scopes."""

from hashlib import sha256
from pathlib import Path
from struct import pack
from types import SimpleNamespace
from tempfile import NamedTemporaryFile

from backward_radix_frame import assignments
from batch_spine_hashes import BRANCH,LEAF
import batch_spine_source as seed
from batch_spine_service import Archive
from batch_spine_transition import make,verify
from build_batch_spine_step import AREA,ID
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from frequency_bank_step import peaks
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_source_batch import aligned_widths


def u32(x):return pack('>I',x)
def u64(x):return pack('>Q',x)
def field(x):return u32(len(x))+x
def text(k):return u32(0xffffffff) if k is None else field(k)
def tape(items):return u32(len(items))+b''.join(items)


def original(case,trace,e):
    if e==len(trace.dates):return trace.original.parent
    if case=='sabre' and e<=4:
        p=Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(e)/'source.receipt'
        if p.is_file():return p
    published=Path('tmp/large-original-source-2026-11-22')/case/str(trace.dates[-1])/'published'/str(e)/'source.receipt'
    if published.is_file():return published
    from carry_splice_reader import unpack
    frame=Path('tmp/rolling-carry-catalog-2026-11-25')/(case+str(trace.dates[-1]))/f'{e}.delta'
    tag,_,cert,end,*_=unpack(frame.read_bytes())
    require(tag==b'CATdelta1' and end==trace.cuts[e].end,"different captured original release")
    dest=AREA/'original'/sha256(cert).hexdigest()
    dest.parent.mkdir(exist_ok=True,parents=True)
    if not dest.exists():
        with NamedTemporaryFile(dir=dest.parent,delete=False) as f:
            f.write(cert);temp=Path(f.name)
        temp.replace(dest)
    require(dest.read_bytes()==cert,"different retained original proof")
    return dest


def emit_origin(trace,start,stop,parent,names_index,raw):
    groups=trace.batches[start:stop]
    base=trace.cuts[start].end
    out=[]
    for end,g in zip(trace.dates[start:stop],groups,strict=True):
        stream=bytearray(u32(end-base))
        p=base
        for w in aligned_widths(base,end):
            stream.extend(raw.at(end).subroot(p,w));p+=w
        ps=sorted({i for ks in g.values() for i in ks});index={i:j for j,i in enumerate(ps)}
        stream.extend(u32(len(ps)))
        for i in ps:stream.extend(u32(i-base)+TreeHash.leaf(trace.records[i]))
        stream.extend(u32(len(g)))
        for k,positions in sorted(g.items()):
            stream.extend(u32(names_index[k])+u32(len(positions)))
            for i in positions:stream.extend(u32(index[i]))
        out.append(bytes(stream));base=end
    order=sorted(names_index,key=names_index.get)
    return trace.original.trust.raw_image+field(parent)+u32(len(order))+b''.join(field(k) for k in order),out


def write_evidence(hints,p):
    hint=bytearray(u32(len(hints)))
    for s,(k,z,n,root),ps in hints:
        hint.extend(u64(s)+text(k)+text(z)+u64(n)+root+b''.join(ps))
    heads,trees,cols=p
    hs=bytearray()
    for item in heads:
        kind,e,*rest=item
        hs.extend(bytes((kind,))+u64(e))
        if kind==LEAF:hs.extend(u64(rest[0])+rest[1])
        elif kind==BRANCH:hs.extend(bytes((rest[0],))+u64(rest[1])+rest[2])
        else:hs.extend(bytes(rest[:2])+u64(rest[2])+rest[3]+rest[4])
    ts=b''.join(tape(values)+tape(sides) for values,sides in trees)
    cs=b''.join(tape(v) for v in cols)
    return [bytes(hint),field(hs),field(ts),field(cs)]


def norm(journal,step,full):
    require(type(journal) is bytes and len(journal)==328 and journal[:72]==b'SpStep01'+step+full,
            'unregistered continuation or seed provenance')
    return b'SpSrc001'+journal[72:]


def prepare(case,start,stop,prior,*,migration):
    trace=seed.prepare(case,464 if case=='sabre' else 144)
    require(1<=start<stop<=len(trace.dates),'unavailable genuine issuance span')
    step=bytes.fromhex(ID.read_text().strip())
    full=bytes.fromhex(seed.IMAGE.read_text().strip())
    incoming=verified_journal(seed.HOST,(full if migration else step).hex(),prior)
    before=incoming if migration else norm(incoming,step,full)
    prior_parent=original(case,trace,start)
    source_parent=original(case,trace,stop)
    image=trace.original.trust.raw_image;policy=trace.original.trust.policy
    begin=verified_journal(seed.HOST,image.hex(),prior_parent)
    end=verified_journal(seed.HOST,image.hex(),source_parent)
    history=Directory(seed.IssueHash,True);raw=Directory(TreeHash,True)
    for body in trace.records[:trace.cuts[stop].end]:raw.append_leaf(TreeHash.leaf(body))
    for c in trace.cuts[:stop+1]:history.append_leaf(c.leaf())
    def reference(e,parent):
        c=trace.cuts[e]
        require(parent==b'CPCARRY1'+policy+u64(c.end)+u32(e)+c.chain,'original signed scope differs')
        return b'SpSrc001'+image+policy+sha256(parent).digest()+u64(e)+u64(c.end)+c.raw+c.chain+u64(c.slots)+u64(1)+c.token+history.at(e+1).root
    require(reference(start,begin)==before,'actual previous issue differs from the independent native prefix')
    target=reference(stop,end);expected=b'SpStep01'+step+full+target[8:]
    job=bytearray(b'SpStepIn'+step+full+bytes([int(not migration)])+field(incoming))
    offsets={'step_identity':8,'seed_identity':40,'prior_scope':77}
    offsets['old_raw_peaks']=len(job);job.extend(peaks(raw,trace.cuts[start].end))
    offsets['old_issued_peaks']=len(job);job.extend(peaks(history,start+1))
    names=sorted({k for g in trace.batches[start:stop] for k in g})
    header,frames=emit_origin(trace,start,stop,end,{k:i for i,k in enumerate(names)},raw)
    offsets['current_original_image']=len(job);job.extend(header)
    archive=Archive();base=0
    for e,g in enumerate(trace.batches[:stop],1):
        new_end=trace.cuts[e].end
        if e>start:
            offsets.setdefault('source_frame',len(job))
            job.extend(frames[e-start-1])
            old=archive.history.heads[-1];hints=archive.old_hints(g)
            changes=assignments(old.slots,base,new_end,g,hints)
            writes={s:v for s,(_,v) in changes.items()}
            material=make(archive.history,e-1,writes)
            nxt,values,_=verify(old,writes,material)
            require(nxt.wire()==trace.cuts[e].head() and all(values[s]==v[0] for s,v in changes.items()),
                    'different authorized sparse transition')
            for k,v in zip(('old_names','old_tokens','old_tables','old_columns'),write_evidence(hints,material),strict=True):
                if len(v)>4:offsets.setdefault(k,len(job)+4)
                job.extend(v)
        require(archive.publish(new_end,g).wire()==trace.cuts[e].head(),'different complete issuer state')
        base=new_end
    all_names=sorted({k for g in trace.batches[:stop] for k in g})
    hdr,frames=emit_origin(trace,0,stop,end,{k:i for i,k in enumerate(all_names)},raw)
    direct=b'SpInput1'+hdr+b''.join(frames)
    return SimpleNamespace(job=bytes(job),expected=expected,trace=trace,prior=prior,source_parent=source_parent,
                           target=target,direct=direct,offsets=offsets,raw=raw,history=history,archive=archive,
                           step=step,full=full,start=start,stop=stop)
