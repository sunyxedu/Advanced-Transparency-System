"""Attach an actual one-context conditional summary to genuine original raw, mapper carry and historical BI views."""

from hashlib import sha256

import binary_historical_control as binary
import certified_mixed_name_source as certified
import confluent_mapper_block as cb
from ct_balance_log import route
import external_prefix_caps as caps
from monotone_graph import Reader
import nested_postings as posts
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
import shared_manifest_source as carry
from checkpoint_service import State


def clock(policy,size,raw,vm):return cb.seal(b'CFclock1',policy,size,raw,vm)


def tag(trust):return cb.seal(b'CFpol001',trust.policy,trust.raw_image,trust.rules().scope)


def row_atoms(frame,points):
    listed,groups=points
    require(len(groups)==len(frame.rows) and all(frame.base<=p<frame.base+frame.count and type(h)is bytes and len(h)==32 for p,h in listed)
            and all(a[0]<b[0] for a,b in zip(listed,listed[1:])), 'wrong complete original semantic site table')
    names=[[] for _ in listed]
    for (key,value),indices in zip(frame.rows,groups,strict=True):
        require(type(indices)is list and len(indices)==value.count and indices and all(type(i)is int and 0<=i<len(listed) for i in indices)
                and all(a<b for a,b in zip(indices,indices[1:])), 'wrong native posting order')
        peaks=[]
        for count,i in enumerate(indices):
            p,h=listed[i];posts.carry(count,peaks,posts.atom(p,h),posts.join);names[i].append(key.to_bytes(32,'big'))
        require(posts.fold(peaks,posts.join)==value,'the emitted rows do not open the original certified canonical key group')
    require(all(names),'unused raw hash in semantic material')
    return [(p,h,tuple(sorted(ks))) for (p,h),ks in zip(listed,names,strict=True)]


def accepted(trust,host,notes,wire,*,expected_end,prior=None,retained=None):
    mode,physical,signed,disclosed,groups,operator=caps.decode(wire);require(mode==b'CFsrc001','wrong source relation')
    source=certified.authentication(trust,host,physical);require(source.size==expected_end,'unlicensed requested original terminal')
    if prior is None:
        require(retained is None and not operator,'unexpected old source context');old=0;prefix=[];first=binary.genesis(trust.rules());old_n=None
    else:
        pin,trust_bytes=prior;require(sha256(trust_bytes).digest()==pin,'different cached independent original state')
        sig,policy,previous,old_n,old_root,old_man,old_header=caps.decode(trust_bytes)
        require(sig==b'CFhold01' and policy==tag(trust) and sha256(retained).digest()==old_man,'unrelated earlier raw-frontier opening')
        reader=Reader(previous);first=binary.Endpoint.parse(reader);reader.done();old=first.index
        prefix=certified.read_frames(trust.policy,retained,0)
        require(len(prefix)==old and source.epochs>old and first.state.size<source.size,'source did not extend the proper chronological frontier')
    after=certified.read_frames(trust.policy,disclosed,first.state.size);frames=[*prefix,*after]
    require(len(after)==len(groups) and len(frames)==source.epochs,'different original mapper frame count')
    verified=carry.open_frames(source,frames,signed,notes);end=verified.binary[1]
    if prior is not None:
        prev=carry._histories(trust,prefix)[1][-1];require(first==prev and verified.binary_views[old]==first.state,'later normalized source changed old native history')
        verify_consistency(old_n,verified.binary[2],old_root,verified.binary[3],tuple(operator))
    data=[]
    for frame,opening in zip(after,groups,strict=True):data.extend(row_atoms(frame,opening))
    policy=tag(trust);initial=clock(policy,first.state.size,first.state.raw,first.vm);final=clock(policy,end.state.size,end.state.raw,end.vm)
    # These tokens identify the one independently licensed deterministic original execution. They are not exported VM memory images.
    block=cb.Recipe(policy,first.state.size,end.state.size,first.state.raw,end.state.raw,(initial,),[cb.Group((),data,0)],{final:0})
    archive=cb.Archive(block);cache=carry.encode(frames)
    held=caps.encode([b'CFhold01',policy,end.wire(),verified.binary[2],verified.binary[3],sha256(cache).digest(),archive.header])
    return block,archive,held,cache,verified.binary_views


def serve(license,pin,requests,packet):
    require(sha256(license).digest()==pin,'wrong held original-source archive')
    tag,initial,headers,raw_views=caps.decode(license);require(tag==b'CFview01' and headers and raw_views,'wrong genuine conditional source')
    qs=caps.decode(packet);require(len(qs)==len(requests),'missing original request');views=[State.decode(v) for v in raw_views];result=[]
    for (e,n,h,k,lo,hi,last,aux),(evidence,bridge) in zip(requests,qs,strict=True):
        require(type(e)is int and 0<=e<len(views) and aux==views[e].mapping and 0<=lo<=hi<=n<=views[e].size,
                'different requested original native release')
        verify_consistency(n,views[e].size,h,views[e].raw,tuple(bridge));rows,_=cb.verify_parts(headers,initial,route(k).to_bytes(32,'big'),lo,hi,last,evidence)
        result.append(rows)
    return tuple(result)
