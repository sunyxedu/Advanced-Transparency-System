"""Bind a frozen two-field decision skeleton to an independently sealed past mapping and a true later source."""

from hashlib import sha256
import certified_mixed_name_source as prior
import external_prefix_caps as caps
from feature_patricia_archive import Directory,Tests,combine,skeleton_bytes,skeleton_read,verify
from named_prefix_patricia import Layout,Archive
from packed_digit_runs import require
from two_axis_layout import Training
import named_patricia_source as original_windows


def begin(trust,host,notes,B,epoch,size,wire):
    held,cache,_=prior.begin(trust,host,notes,'lex',B,epoch,size,wire)
    normalized,facts=caps.decode(cache)
    frames=prior.read_frames(trust.policy,normalized,0)
    known,dates,_=prior.changes(frames,facts,True)
    t=Training(known,dates,B);result=t.best(t.hash_height)
    skeleton=skeleton_bytes(B,result.tree)
    return caps.encode([b'DXearly1',held,skeleton]),cache


def attach(trust,host,notes,pin,early,cache,wire):
    require(sha256(early).digest()==pin,'different independently held earlier training decision')
    tag,old,skeleton=caps.decode(early)
    require(tag==b'DXearly1','different declared training algorithm')
    B,decisions=skeleton_read(skeleton)
    # The established lexical source adapter verifies both receipts, the native history
    # and the signed operator extension. Its simultaneous ordinary/lexical rebuild is a charged control.
    _,_,views,paid=prior.attach(trust,host,notes,sha256(old).digest(),old,cache,wire)
    h=caps.decode(old)
    require(h[4]=='lex' and B==h[5],'different earlier layout capacity')
    normalized,earlier_names=caps.decode(cache)
    before=prior.read_frames(trust.policy,normalized,0)
    message=caps.decode(wire)
    later=prior.read_frames(trust.policy,message[3],h[7])
    _,_,edits=prior.changes([*before,*later],[*earlier_names,*message[4]],True)
    historic=Archive(Layout(0))
    links=[(0,0)]
    for i,rs in enumerate(edits[:len(before)],1):
        root=historic.append(rs)
        require(root==views[i].mapping,'wrong genuine pre-migration directory')
        links.append((0,i))
    learned=Directory(B,decisions)
    learned.append([(name,k,historic.current[k]) for k,(name,addr) in historic.names.items()])
    for rs in edits[len(before):]:
        learned.append(rs)
        links.append((1,len(learned.roots)-1))
    directory=combine(B,[(historic,'hash'),(learned,'local')],links)
    headers=[directory.root(e) for e in range(len(links))]
    require(len(headers)==len(views),'incomplete true old heads')
    # The verification-only reader uses the local bits and licensed roots, not the trained shape.
    license=caps.encode([b'DXroots1',B,headers,[v.encode() for v in views]])
    return directory,license,dict(skeleton_bytes=len(skeleton),normalized_old_bytes=len(normalized),
        normalized_new_bytes=len(message[3]),prior_common_control=paid,branch_words=directory.branches,
        leaf_words=directory.leaves)


def read(license,held,requests,packet):
    from checkpoint_service import State
    require(sha256(license).digest()==held,'wrong held original-sourced directory roots')
    tag,B,roots,original=caps.decode(license)
    require(tag==b'DXroots1' and len(roots)==len(original) and len(requests)==len(packet),'wrong two-field response')
    tests=Tests(B)
    result=[]
    for q,proof in zip(requests,packet,strict=True):
        epoch,raw_n,raw,key,lo,hi,latest,aux=q
        require(type(epoch) is int and 0<=epoch<len(roots),'different original epoch')
        v=State.decode(original[epoch])
        require(v.mapping==aux,'wrong old original auxiliary root')
        result.append(original_windows.read(tests,roots[epoch],v,(key,raw_n,raw,lo,hi,latest),proof,
                                            verify_point=verify))
    return tuple(result)
