"""Register transposed roots from a genuine original CARRY execution, then check native keyed historical reads."""

from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack
from tempfile import TemporaryDirectory

from checkpoint_buffer import compact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import lifetime_transpose as lt
import lifetime_validity_flat as flat
from lifetime_stable_control import Stable
from monotone_graph import Reader
import nested_binary_control as binary
import nested_postings as posts
import nested_terminal as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion,consistency_path,verify_consistency
import shared_manifest_source as carry


def leaf(e,size,raw,mapping,ref):
    return TreeHash.leaf(b'LTdated1'+pack('>QQ',e,size)+raw+mapping+ref.wire())


def source_versions(frames):
    front={};previous={};lives=[];epochs=len(frames)+1;events=[{}]
    for e,m in enumerate(frames,1):
        updates={}
        for k,ref in m.rows:
            key=k.to_bytes(32,'big')
            if key not in front:front[key]=terminal.Frontier()
            item=front[key].append_leaf(ref)
            head=binary.head(item).posting
            if key in previous:
                birth,old=previous[key];lives.append((birth,e,key,old))
            previous[key]=e,head;updates[key]=head
        events.append(updates)
    lives.extend((birth,epochs,key,head) for key,(birth,head) in previous.items())
    return epochs,sorted(lives,key=lambda x:(x[0],x[2])),events


def instantiate(epochs,lives,method):
    if method=='stable':return Stable(epochs,lives)
    if method in ('linear','linear-density'):
        from linear_lifetime_archive import LinearHistory
        return LinearHistory(epochs,lives,density_aware=method=='linear-density')
    if method in ('flat','grouped'):return flat.Flat(epochs,lives,method=='grouped')
    return lt.History(epochs,lives,method=method)


def compile_frames(frames,method):
    epochs,lives,events=source_versions(frames)
    return instantiate(epochs,lives,method),events


def register(trust,host,note,fields):
    tag,method,receipt,signed,normalized=fields;require(tag==b'LTreg001','wrong retrospective source')
    with TemporaryDirectory() as td:
        path=Path(td)/'origin';path.write_bytes(receipt)
        source=carry.verify(trust,path,host,signed,normalized,note)
    return register_projection(trust,method,source)


def register_projection(trust,method,source):
    """Compile one profile from the already verified original source disclosure."""
    hist,events=compile_frames(source.manifests,method);views=source.binary_views
    catalogue=Directory(TreeHash,True)
    static=isinstance(hist,flat.Flat)
    for e,(v,r) in enumerate(zip(views,hist.roots,strict=True)):
        catalogue.append_leaf(leaf(e,v.size,v.raw,v.mapping,lt.EMPTY if static else r))
    header=[b'LTcert01',trust.rules().scope,method,views[-1].size,views[-1].raw,len(views),catalogue.root(),len(hist.keys),hist.births.root(),
            hist.global_root.wire() if static else b'']
    return hist,views,catalogue,header,events


def make_first(original,receipt,signed,questions,*,authority='carry',allow_replay=False,public_calendar=None):
    """Choose a complete first-reader packet for original BI queries and optional local enrollment."""
    from lifetime_fused_source import packed_choices,permitted
    choices = packed_choices(original,receipt,signed,questions,allow_replay=allow_replay,
                             public_calendar=public_calendar)
    allowed=[value for name,value in choices.items() if permitted(authority,name)]
    require(allowed,'no available reader at the requested original source authority')
    return min(allowed,key=lambda entry:len(entry[1]))[1]


def read_first(trust,host,note,questions,packet,*,method=None,authority='carry',mapper=None,public_calendar=None):
    """Verify a full cold answer and optionally enroll a local retrospective layout."""
    from lifetime_fused_source import read_projection
    answers,projection = read_projection(trust,host,note,questions,packet,authority=authority,mapper=mapper,
                                         public_calendar=public_calendar)
    enrollment = register_projection(trust,method,projection) if method is not None else None
    return answers,enrollment


def header_hash(fields):return sha256(b'LTcache1'+caps.encode(fields)).digest()


def compact_path(proof):
    key,head,route=proof
    out=bytearray()
    for right,sibling in route:out.extend(bytes([int(right)])+sibling.wire())
    return bytes(out)


def unpack_path(key,head,data):
    reader=Reader(data);out=[]
    while reader.at<len(data):
        direction=reader.number(1);require(direction<2,'invalid point branch')
        out.append((bool(direction),lt.Ref(reader.number(8),reader.take(32))))
    return key,head,tuple(out)


def read_item(encoded):
    r=Reader(encoded);n=r.number(8);height=r.number(4);a,b,d=unpack('>QQQ',r.take(24))
    ref=posts.Ref(a,b,d,r.take(32));word=terminal.Item(n,height,ref,r.take(32));r.done()
    return word


def posting_wire(proof):
    return [v if type(v)is bytes else compact_ref(v[0])+compact_ref(v[1]) for v in proof]


def posting_read(fields):
    out=[]
    for v in fields:
        if len(v)==32:out.append(v)
        else:
            r=Reader(v);out.append((carry._ref(r),carry._ref(r)));r.done()
    return tuple(out)


def make(hist,views,catalogue,queries,original,*,root_at=None):
    dates=sorted({q[0] for q in queries});entries=[]
    for e in dates:
        v=views[e];r=hist.roots[e] if root_at is None else root_at(e);entries.append([v.size,v.raw,v.mapping,b'' if isinstance(hist,flat.Flat) else r.wire(),
                                                  inclusion_path(catalogue.at(len(views)),e)])
    requested=sorted({(q[0],route(q[3])) for q in queries})
    key_proofs=[];records={};original_roots={}
    for e,k in requested:
        key=k.to_bytes(32,'big');point=hist.open(e,key)
        if point is None:
            key_proofs.append([0,hist.birth_open(key)]);original_roots[e,k]=None
        else:
            dates_,roots=original.ordinary.versions[k];j=bisect_right(dates_,views[e].size)-1
            require(j>=0,'original directory does not know the claimed key')
            node=roots[j];h=binary.head(node.item).posting
            require(h==point[1],'different genuine original terminal digest')
            key_proofs.append([1,node.item.encode(),point[2] if isinstance(hist,flat.Flat) else compact_path(point)])
            original_roots[e,k]=node.history
    posts_proof=[];pins=sorted({(q[0],q[1]) for q in queries})
    bridges=[consistency_path(original.tree.at(views[e].size),n) for e,n in pins]
    for e,_,_,name,lo,hi,latest,_ in queries:
        top=original_roots[e,route(name)]
        evidence=posts.prove([top] if top else [],lo,hi,latest);posts_proof.append(posting_wire(evidence))
        selected=posts.read((top.ref,) if top else (),lo,hi,latest,evidence)
        for p,h in selected:
            require(TreeHash.leaf(original.raw[p])==h,'original group opened a different input')
            records[p]=original.raw[p]
    return [b'LTread01',entries,key_proofs,bridges,posts_proof,[records[p] for p in sorted(records)]]


def read(trust,pin,header,questions,wire):
    tag,scope,method,extent,final,epochs,catalogue,count,birth,fixed=header
    static=method in ('flat','grouped')
    require(header_hash(header)==pin and tag==b'LTcert01' and scope==trust.rules().scope and
            method in ('sqrt','dyadic','alon','linear','linear-density','stable','flat','grouped') and type(extent)is int and extent>=0 and lt.word(final) and
            type(epochs)is int and epochs>0 and lt.word(catalogue) and type(count)is int and count>=0 and lt.word(birth) and
            type(fixed)is bytes and len(fixed)==(40 if static else 0),'different registered source')
    label,dates,paths,bridges,posting,bodies=wire
    require(label==b'LTread01','wrong historical packet')
    views={};wanted=sorted({q[0] for q in questions});pairs=sorted({(q[0],route(q[3])) for q in questions})
    for e,(size,raw,mapping,w,path) in zip(wanted,dates,strict=True):
        require(type(e)is int and 0<=e<epochs and 0<=size<=extent and lt.word(raw) and lt.word(mapping)
                and type(w)is bytes and len(w)==(0 if static else 40),'incorrect historical date')
        record=fixed if static else w;ref=lt.Ref(int.from_bytes(record[:8],'big'),record[8:])
        verify_inclusion(epochs,e,leaf(e,size,raw,mapping,lt.EMPTY if static else ref),catalogue,tuple(path));views[e]=size,raw,mapping,ref
    heads={}
    for (e,k),p in zip(pairs,paths,strict=True):
        key=k.to_bytes(32,'big')
        if p[0]==0:
            require(len(p)==2,'invalid empty source key statement')
            began=(flat.group_birth(views[e][3],key,p[1]) if method=='grouped' else
                   lt.check_birth(count,birth,key,tuple((j,n,t,tuple(path)) for j,n,t,path in p[1])))
            require(began is None or e<began,'source key was already active');heads[e,k]=()
        else:
            require(p[0]==1 and len(p)==3,'invalid native point')
            item=read_item(p[1]);head=binary.head(item).posting
            if method=='grouped':flat.verify_group(views[e][3],e,key,head,p[2])
            elif method=='flat':flat.verify(views[e][3],e,key,head,p[2])
            else:lt.verify(views[e][3],key,unpack_path(key,head,p[2]))
            heads[e,k]=(item.ref,)
    expected={};pins={};answers=[]
    for (e,n,h,name,lo,hi,latest,mapping),proof in zip(questions,posting,strict=True):
        size,raw,old,_=views[e]
        require(mapping==old and type(n)is int and type(lo)is int and type(hi)is int and 0<=lo<=hi<=n<=size and
                type(latest)is bool and lt.word(h),'different independent original map or invalid query')
        require(pins.setdefault((e,n),h)==h,'contradictory original raw pins')
        found=posts.read(heads[e,route(name)],lo,hi,latest,posting_read(proof));answers.append(found)
        for p,v in found:require(expected.setdefault(p,v)==v,'conflicting original position values')
    for (e,n),path in zip(sorted(pins),bridges,strict=True):
        size,raw,_,_=views[e];verify_consistency(n,size,pins[e,n],raw,tuple(path))
    raw_map={}
    for pos,data in zip(sorted(expected),bodies,strict=True):
        require(type(data)is bytes and TreeHash.leaf(data)==expected[pos],'wrong historical raw record')
        raw_map[pos]=data
    return tuple(tuple((p,raw_map[p]) for p,_ in answer) for answer in answers)
