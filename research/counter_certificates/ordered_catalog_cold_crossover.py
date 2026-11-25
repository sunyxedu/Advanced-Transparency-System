"""Cold packet controls for joined, bare CARRY, and raw-replay catalogue windows."""

from pathlib import Path
from tempfile import TemporaryDirectory

import catalog_output_conditioned as output
from check_causal_cochange_origin import public
from check_ct_certified_service import policy
from check_ordered_catalog_source import HOST, ID, read_journal
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from multihead_repair_receiver import best_transport, transport
from ordered_catalog_receipt import verify_query
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_genesis as genesis
import shared_window_genesis_head as origin
import shared_manifest_source as carry
import rank_source_windows as native


def best(obj, compressed_receipt):
    """Both services get identical whole-packet and two-part compression."""
    whole, codec=best_transport(obj)
    suffix, subcodec=best_transport([obj[0],*obj[2:]])
    separate=b'OZs1'+len(compressed_receipt).to_bytes(4,'big')+compressed_receipt+suffix
    return min(((whole,'whole/'+codec),(separate,'separate/'+subcodec)),key=lambda p:len(p[0]))


def unpack(packet):
    if not packet.startswith(b'OZs1'):
        return transport(packet)
    n=int.from_bytes(packet[4:8],'big')
    require(0<n<len(packet)-8,'invalid split receipt frame')
    receipt=transport(packet[8:8+n])
    tag,*body=transport(packet[8+n:])
    require(type(receipt) is bytes,'malformed native receipt')
    return [tag,receipt,*body]


def raw_read(case,request,raw_packet):
    from check_extension_crossover import brotli_bytes
    _,trust,wasm,driver,notes=public(case)
    epoch,n,pin,key,lo,hi,last=request
    require(type(epoch) is int and epoch>0 and 0<=lo<=hi<=n,'invalid original request')
    if raw_packet.startswith(b'GRB'):
        raw_packet=genesis.TAG+raw_packet[3:4]+brotli_bytes(raw_packet[4:],compress=False)
    signed,rows,embedded=genesis.unpack(raw_packet,n)
    require(embedded is None,'different installed source mapper')
    tree=Directory(TreeHash,True)
    for row in rows:
        tree.append_leaf(TreeHash.leaf(row))
    require(tree.root()==pin,'different requested original raw head')
    external,_,_=origin.read(trust.origin,tree.at(n),signed,notes)
    hits=[]
    with policy(driver,wasm,trust.policy) as mapper:
        for start in range(0,n,128):
            batch=rows[start:start+128]
            result=mapper(batch)
            require(len(result)==len(batch),'incomplete original program response')
            hits.extend([p,rows[p]] for p,names in enumerate(result,start) if lo<=p<hi and key in names)
    return [external,hits[-1:] if last else hits]


def cold(case,request,packet):
    if packet.startswith((genesis.TAG,b'GRB')):
        return raw_read(case,request,packet)
    _,trust,_,_,notes=public(case)
    tag,receipt,link,*fields=unpack(packet)
    epoch,n,pin,key,lo,hi,last=request
    require(type(epoch) is int and epoch>0 and 0<=lo<=hi<=n and type(last) is bool,'invalid protected request')
    if tag==b'OCBplus1':
        from check_online_slot_dictionary import infrastructure
        from ct_balance_log import route
        from flat_sorted_source import Anchor, Approved, bind_authorities, read_cut
        from snapshot_hash_archive import read
        require(len(fields)==3,'invalid sorted B+ source controls')
        prior,history,proof=fields
        base=HOST.parents[3]
        _,_,original_image,_,_=infrastructure(case,'ordinary',base)
        image=(base/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip()
        with TemporaryDirectory() as d:
            f=Path(d)/'seal';f.write_bytes(receipt)
            anchor=Anchor.parse(verified_journal(HOST,image,f))
        native_source=bind_authorities('ordinary',trust,original_image,prior,anchor.policy,anchor.last,
                                       anchor.certified,link,notes,compact_signature=True)
        cut=read_cut(Approved(anchor,'ordinary',native_source),*history)
        require((cut.epoch,cut.size,cut.raw)==(epoch,n,pin),'wrong original B+ raw issue')
        answers=read(cut,[(route(key),lo,hi,last)],proof)
        return [native_source[2],[list(v) for v in answers[0]]]
    if tag==b'OCcarry1':
        require(len(fields)==1,'invalid CARRY query response')
        with TemporaryDirectory() as d:
            f=Path(d)/'seal';f.write_bytes(receipt)
            source=carry.authenticate(trust,f,HOST)
        observed={}
        results,_=native._read('raw',source,[[0,n,pin,key,lo,hi,last,None]],fields[0],
                               lambda end,root:origin.read_digest(trust.origin,end,root,link,notes),observed=observed)
        require(epoch<len(observed['issued_sizes']) and observed['issued_sizes'][epoch]==n,
                'wrong authenticated CARRY issuance index')
        return [observed['external_signed_size'],[list(v) for v in results[0]]]
    require(tag in (b'OCdirect',b'OCknown1') and len(fields)==2,'invalid ordered query response')
    proof,bodies=fields
    with TemporaryDirectory() as d:
        f=Path(d)/'seal'
        f.write_bytes(receipt)
        checked=verified_journal(HOST,ID.read_text().strip(),f)
    views,external=read_journal(checked,trust,link,notes,compact=True)
    require(epoch<=len(views) and views[epoch-1][:2]==(n,pin),'wrong original historic raw pin')
    peaks=[r for _,r in views[epoch-1][2]]
    hashes=[TreeHash.leaf(b) for b in bodies]
    if tag==b'OCknown1':
        hits=output.read(peaks,key,lo,hi,proof,latest=last,raw_digests=hashes)
    else:
        hits=verify_query(peaks,key,lo,hi,proof,latest=last)
    require([h for _,h in hits]==hashes,'incorrect original returned raw record')
    return [external,[[p,b] for (p,_),b in zip(hits,bodies,strict=True)]]
