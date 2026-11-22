"""A previous original issuance plus a raw suffix, verified against the actual stateful mapper's cumulative outputs."""

from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import compact_snapshot_hash as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import flat_sorted_source as flat
import fork_checkpoint as carry
import mixed_earlier_cover as mix
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
import rank_envelope_batch as ranks
import rfc_source_batch as tiles
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_hash_archive as index
import snapshot_window_service as windows
from vindex_history import uint


def actual_context(m,kind,source):
    from ct_semantic_index import verified_journal
    name=('sabre' if m.s.trust.origin=='sabre' else 'go')+str(m.frames.cuts[-1].size)
    cert=source/name/'receipt'
    return [cert.read_bytes(),verified_journal(m.s.host,m.s.images[kind],m.s.receipts[kind]),caps.encode(m.s.signature)]


def opened(s,kind,source_id,context):
    require(type(context) is list and len(context)==3 and all(type(v) is bytes for v in context),'incorrect held original flat source')
    with TemporaryDirectory() as tmp:
        p=Path(tmp)/'flat.receipt';p.write_bytes(context[0]);return flat.cold(kind,s.trust,source_id,p,s.images[kind],context[1],caps.decode(context[2]),s.host,s.notes)


def annotated_frame(policy_id,start,hashes,groups):
    require(type(groups) is list,'missing ordered original source catalogue');known=set();rows=[];output=[]
    blank,_=manifest.from_leaves(policy_id,start,hashes,[() for _ in hashes])
    for k,points in groups:
        require(type(k) is bytes and len(k)==32 and k not in known and type(points) is list and points and points==sorted(set(points))
                and all(uint(i) and i<len(hashes) for i in points),'unbound original group row');known.add(k);group=hist.Group();key=int.from_bytes(k,'big')
        for off in points:
            at=start+off;group.append(hist.Node.single(at,hashes[off]));output.append((key,at,hashes[off]))
        rows.append((key,group.root().ref))
    return manifest.Manifest(policy_id,start,len(hashes),blank.roots,tuple(rows)),output


def derive(s,start,raw,counts,old_chain,epoch,advice,hashes=None,*,native_classes=None):
    require(type(counts) is list and counts and all(uint(v) and 0<v<=1<<20 for v in counts) and sum(counts)==len(raw),'invalid original suffix segmentation')
    rows=[];offset=0;chain=old_chain
    leaves=[hashes[start+j] for j in range(len(raw))] if hashes is not None else [TreeHash.leaf(v) for v in raw]
    if advice is None:
        with policy(s.reader,s.wasm,s.trust.policy) as fresh:
            for n in counts:
                slab=raw[offset:offset+n];labels=fresh(slab)
                if native_classes is not None:
                    from source_key_classes import partition
                    native_classes.append(partition(labels).wire())
                local=leaves[offset:offset+n];m,_=manifest.from_leaves(s.trust.policy,start+offset,local,labels);chain=carry.append(chain,m.statement())
                rows.extend((route(k),start+offset+i,h) for i,(h,names) in enumerate(zip(local,labels,strict=True)) for k in set(names));offset+=n
    else:
        require(type(advice) is list and len(advice)==len(counts),'wrong number of candidate source frames')
        for n,groups in zip(counts,advice,strict=True):
            m,values=annotated_frame(s.trust.policy,start+offset,leaves[offset:offset+n],groups)
            chain=carry.append(chain,m.statement());rows.extend(values);offset+=n
    return sorted(rows),chain,carry.source_journal(s.trust.policy,start+len(raw),epoch+len(counts),chain)


def annotation(m,first):
    out=[]
    for before,rows,catalogue in zip(m.frames.cuts[first:-1],m.frames.records[first:],m.frames.frames[first:],strict=True):
        bykey=defaultdict(list)
        for k,p,_ in rows:bykey[k].append(p-before.size)
        # Source orders groups by the mapper names; route order may differ.
        r=Reader(catalogue);n,terms=r.number(4),r.number(4)
        r.take(32*len(tiles.aligned_widths(before.size,before.size+n)))
        from shared_manifest_source import _groups
        entries=_groups(r,terms);r.done();out.append([[k.to_bytes(32,'big'),sorted(bykey[k])] for k,_ in entries])
    return out


def build(m,kind,questions,first,explicit):
    s=m.s;end=m.frames.cuts[-1];cut=m.frames.cuts[first];require(0<=first<end.epoch,'invalid old occurrence issuance')
    ids=sorted({first,end.epoch}|{q[0] for q in questions});v={i:s.views[kind][i] for i in ids}
    normalized,pins=windows.parameters(kind,s.sources[kind],v,questions,end.size,end.raw)
    tail=s.raw[cut.size:end.size];fresh=[(k,p,h) for f in m.frames.records[first:] for k,p,h in f];earlier,_,_=mix.partition(normalized,sorted(fresh),cut.size)
    peek=m.archive.snapshot(first);prefix=compact.compact(peek.head,earlier,peek.prove(earlier,s.raw[:cut.size])) if earlier else None
    points=list(range(cut.size,end.size));raw=bytearray();ranks._raw_packet(s.tree.at(end.size),ranks._params(end.size,pins),points,pins,raw)
    wire,path=m.frames.opening(first)
    return [b'MXframe1',wire,list(path),s.catalogues[kind].prove(ids),bytes(raw),[b.size-a.size for a,b in zip(m.frames.cuts[first:-1],m.frames.cuts[first+1:],strict=True)],
            list(tail),annotation(m,first) if explicit else None,prefix]


def read(s,kind,questions,approved,packet,*,stats=False):
    require(type(packet) is list and len(packet)==9 and packet[0]==b'MXframe1','invalid certified-source suffix packet')
    end=approved.anchor.last;cut=flat.read_cut(approved,packet[1],packet[2]);require(cut.epoch<end.epoch and cut.size<end.size,'non-earlier certified prefix')
    ids=sorted({cut.epoch,end.epoch}|{v[0] for v in questions})
    v,clocks=issued.verify_with_clocks(approved.native,ids,packet[3]);n,h,_=release(kind,v[cut.epoch]);require((n,h,clocks[cut.epoch])==(cut.size,cut.raw,cut.chain) and clocks[end.epoch]==end.chain,'different original source epoch')
    normal,pins=windows.parameters(kind,approved.native,v,questions,end.size,end.raw)
    raw=packet[6];require(type(raw) is list and len(raw)==end.size-cut.size and all(type(x) is bytes for x in raw),'incomplete original tail')
    points=list(range(cut.size,end.size));hashes={i:TreeHash.leaf(x) for i,x in zip(points,raw,strict=True)}
    r=Reader(packet[4]);cost=ranks._read_raw(end.size,ranks._params(end.size,pins),points,pins,hashes,r);r.done()
    require(len(packet[5])==end.epoch-cut.epoch,'wrong original publication count')
    rows,chain,journal=derive(s,cut.size,raw,packet[5],cut.chain,cut.epoch,packet[7],hashes);require(chain==end.chain,'candidate labels disagree with the authenticated original stateful mapper')
    small,uses,late=mix.partition(normal,rows,cut.size)
    if small:early=index.read(cut,small,packet[8])
    else:require(packet[8] is None,'surplus earlier lookup');early=()
    answers=tuple((early[i] if i is not None else ())+tuple((p,raw[p-cut.size]) for p in part) for i,part in zip(uses,late,strict=True))
    if not stats:return answers
    return answers,dict(seam=cut.size,stop=end.size,fresh_occurrences=len(rows),source_journal=journal.hex(),frames=len(packet[5]),
                        suffix_raw_bytes=sum(map(len,raw)),suffix_records=len(raw),prefix_questions=len(small),
                        prefix_results=sum(len(early[i]) for i in uses if i is not None),suffix_results=sum(map(len,late)),
                        native_rfc_joins=cost,raw_pin_bytes=len(packet[4]),annotation_bytes=len(caps.encode(packet[7])) if packet[7] is not None else 0)
