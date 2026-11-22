"""Extend an original flat occurrence catalogue from an authenticated prefix and serve its old roots."""

from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

import external_prefix_caps as caps
import flat_sorted_source as flat
from ct_semantic_index import verified_journal
from monotone_graph import field
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_source_batch import aligned_widths
import snapshot_window_service as windows
from vindex_history import digest


def peaks(tree, n):
    start = 0
    out = bytearray()
    for width in aligned_widths(0,n):
        out.extend(tree.subroot(start,width))
        start += width
    return bytes(out)


def literal_edit(before, after, batch):
    """Reveal the complete old tree as a reference witness in the same proof syntax."""
    if not batch:
        return b""
    fresh = {(k,p) for k,p,_ in batch}
    tape = bytearray()
    old_ops, new_ops = [], []
    def traverse(snapshot, pid, offset, n, new):
        if n == 0:
            return
        page = snapshot.page(pid)
        if n == 1:
            value = page.slots[offset]
            if page.level:
                traverse(snapshot,value,0,len(snapshot.page(value).slots),new)
            elif new:
                new_ops.append(int(value in fresh))
            else:
                k,p = value
                tape.extend(b'\1'+k.to_bytes(32,'big')+pack('>Q',p)+snapshot.archive.raw_hashes[p])
                old_ops.append(0)
        else:
            m = split_size(n)
            traverse(snapshot,pid,offset,m,new)
            traverse(snapshot,pid,offset+m,n-m,new)
            (new_ops if new else old_ops).append(2 if new else 1)
    for snapshot, later in [(before,False),(after,True)]:
        page = snapshot.head.page
        traverse(snapshot,page,0,len(snapshot.page(page).slots),later)
    def packed(ops,width):
        out = bytearray((len(ops)*width+7)//8)
        for i,x in enumerate(ops):
            out[i*width//8] |= x << (i*width%8)
        return out
    return b'BEedit01'+pack('>I',before.head.count)+tape+packed(old_ops,1)+packed(new_ops,2)


def bound_payload(journal,bootstrap,step):
    require(digest(bootstrap) and digest(step) and journal[:72]==b'EBbound1'+bootstrap+step,
            'incorrect incremental source authority or unresolved source relation')
    payload=journal[72:]
    flat.Anchor.parse(payload)
    return payload


def build(source,material,archive,bootstrap,step,start,stop,previous,issuers,edit):
    require(0<=start<=stop<len(material.cuts) and digest(bootstrap) and digest(step),'invalid edit calendar')
    old=material.cuts[start]
    target=material.cuts[stop]
    trees=(source.tree.at(old.size),material.catalogue.at(start))
    if not previous:
        require(start==0 and stop>0,'unverified prior source')
        mode,prefix=0,b''
    else:
        prev_image,journal=previous
        if journal[:8]==b'BHclaim1':
            mode=1
            require(prev_image==bootstrap,'unexpected bootstrap program')
            old_claim=flat.Anchor.parse(journal)
            core=old_claim.policy+old_claim.last.wire()+old_claim.catalogue
        else:
            require(prev_image==step and journal[8:72]==bootstrap+step,'different inductive source program')
            if journal[:8]==b'EBcore01':
                mode,core=2,journal[72:]
            else:
                mode=3
                old_claim=flat.Anchor.parse(bound_payload(journal,bootstrap,step))
                core=old_claim.policy+old_claim.last.wire()+old_claim.catalogue
        require(core==material.policy+old.wire()+material.catalogue.at(start).root,'wrong genuine prior source state')
        prefix=field(journal)
    require(stop>start or mode==2 and issuers,'empty recursive extension')
    fixed=bytearray(b'EBinput1'+bootstrap+step+material.policy+bytes([mode])+prefix+pack('>I',stop-start))
    if stop>start:
        fixed.extend(peaks(trees[0],old.size)+peaks(trees[1],start))
    witnesses=[]
    for t in range(start,stop):
        batch=material.records[t]
        witness=edit(archive.snapshot(t),archive.snapshot(t+1),batch)
        fixed.extend(material.frames[t]+material.openings[t]+field(witness))
        witnesses.append(len(witness))
    require(len(issuers)<=2,'invalid issued source count')
    fixed.append(len(issuers))
    for image,value in issuers:
        fixed.extend(image+field(value))
    if issuers:
        code=b'EBbound1'
        payload=flat.Anchor(material.policy,target,material.catalogue.at(stop).root,
                            tuple((i,sha256(v).digest()) for i,v in issuers)).wire()
    else:
        code=b'EBcore01'
        payload=material.policy+target.wire()+material.catalogue.at(stop).root
    return bytes(fixed),code+bootstrap+step+payload,witnesses


def cold(kind,trust,bootstrap_image,step_image,native_image,host,notes,requests,context,packet):
    value=caps.decode(context)
    require(type(value) is list and len(value)==3 and isinstance(value[0],bytes),'wrong incremental source envelope')
    receipt,prior,signed=value
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'incremental.receipt'
        path.write_bytes(receipt)
        journal=verified_journal(host,step_image,path)
    checked=bound_payload(journal,bytes.fromhex(bootstrap_image),bytes.fromhex(step_image))
    end=flat.Anchor.parse(checked).last
    if prior[:8]==b'ASold001':
        prior=windows.expand_endpoint(kind,trust,requests,prior,end.size,end.epoch,end.chain,end.raw)
    approved=flat.bind(kind,trust,native_image,prior,checked,signed,notes)
    return windows.read(approved,requests,packet)
