"""Compare an actual new-tail positive and absence against the existing genuine BI and BG2 query readers."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import binary_historical_control as bi
from check_alphabetic_menu_large import sha_meter
from check_shared_window_service import wanted
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
import group_boundary_log as bg
import registered_rows as grouped_issuer
from original_extension_indexes import build_case
import shared_window_codec as codec
from snapshot_hash_archive import Archive,read


def metered(counter,action):
    before=dict(counter)
    value=action()
    return value,{k:counter[k]-v for k,v in before.items()}


def old_packet(packet,check,expected,counter):
    wire,_=codec.encode(caps.decode(packet))
    recovered=caps.encode(codec.decode(wire))
    answer,metric=metered(counter,lambda:check(recovered))
    assert tuple(answer)==expected
    return dict(warm_wire=len(wire),raw_native_codec=len(packet),hashes=metric)


def terminal_cold(source,q,mode,body,expected):
    """Earlier native registries can expose their terminal cut directly from their own original receipt."""
    kind='grouped' if mode=='BG2_packed' else 'ordinary'
    checked_question=list(q)
    sig=caps.encode(source.signature) if type(source.signature[0]) is dict else source.signature
    payload=[b"STctrl01",source.receipts[kind].read_bytes(),sig,caps.decode(body)]
    if kind=='grouped':
        checked_question[-1]=source.views['grouped'][-1].root
        payload.append(list(source.grouped.roots[-1]))
    wire,_=codec.encode(payload)
    decoded=codec.decode(wire)
    assert decoded[0]==b"STctrl01"
    signed=caps.decode(decoded[2]) if type(decoded[2]) is bytes else decoded[2]
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'original.receipt'
        path.write_bytes(decoded[1])
        if kind=='grouped':
            orig=grouped_issuer.verify_source(source.trust,source.images[kind],[path],source.host,signed,source.notes,
                                             grouped=True,joint_births=True)
            p,last=orig[:2]
            rows,births=decoded[4]
            assert grouped_issuer.combined(p,rows,births)==last.root
            view=grouped_issuer.View(last.index,last.root,last.cut,rows,births)
            answer=bg.read(orig,(rows,births),view,checked_question,caps.encode(decoded[3]))
        else:
            orig=bi.verify_source(source.trust,source.images[kind],[path],source.host,signed,source.notes)
            last=orig[1]
            reader=bi.read_best if mode=='BI_held_cover' else bi.read
            answer=reader(orig,last.index,last.state,checked_question,caps.encode(decoded[3]))
    assert tuple(answer)==expected
    return len(wire)


def run(case,end,folder,*,preview=False):
    source=build_case(case,end,verified=not preview,preview=preview)
    if preview:
        # Local price estimate only. Neither native application receipt nor the flat receipt is assumed sealed.
        from detached_graph_read import signed_link
        spec=source.trust.rules()
        tip=source.ordinary.states[-1]
        n,pinned=signed_link(source.trust.origin,source.signature,tip.state,source.notes)
        source.sources={
            'ordinary':(spec,tip,n,pinned),
            'grouped':grouped_issuer.VerifiedGroupSource(spec,source.grouped.states[-1],n,pinned),
        }
    epoch=len(source.views['ordinary'])-1
    older=source.views['ordinary'][epoch-1].size
    qs=[q for q in source.requests['ordinary'] if q[0]==epoch and q[1]==end and older<=q[4]<q[5]]
    truth=wanted(source,qs)
    positive=min((i for i,v in enumerate(truth) if any(p>=older for p,_ in v)),key=lambda i:(len(truth[i]),i))
    absent=next(i for i,v in enumerate(truth) if not v)
    archive=Archive(stride=2,top_level=3)
    material=flat.Material(source,archive)
    home=folder/(case+str(end))
    receipt=home/'receipt'
    image=(folder/'approved/flat_sorted_source.id').read_text().strip()
    if not preview and receipt.is_file():
        for kind in ('ordinary','grouped'):
            prior=verified_journal(source.host,source.images[kind],source.receipts[kind])
            approved=flat.cold(kind,source.trust,image,receipt,source.images[kind],prior,
                               source.signature,source.host,source.notes)
            opening=source.ordinary.issuance(epoch) if kind=='ordinary' else source.grouped.issued(epoch)
            assert flat.read_native_cut(approved,*material.opening(epoch),opening)==material.cuts[-1]
    def one(i,counter):
        q=qs[i]
        qg=[*q[:-1],source.views['grouped'][-1].root]
        expected=truth[i]
        args=epoch,end,q[3],*q[4:7]
        orig=source.sources['ordinary']
        view=source.views['ordinary'][-1]
        packets={'BI_original':source.ordinary.query(*args),'BI_held_cover':source.ordinary.best(*args),
                 'BG2_packed':bg.query(source.grouped,*args)}
        checks={
            'BI_original':old_packet(packets['BI_original'],lambda w:bi.read(orig,epoch,view,q,w),expected,counter),
            'BI_held_cover':old_packet(packets['BI_held_cover'],lambda w:bi.read_best(orig,epoch,view,q,w),expected,counter),
            'BG2_packed':old_packet(packets['BG2_packed'],lambda w:bg.read(source.sources['grouped'],source.grouped.roots[-1],
                                                                          source.views['grouped'][-1],qg,w),expected,counter),
        }
        if not preview and i in (positive,absent):
            for name,pkt in packets.items():
                checks[name]['terminal_cold_bytes']=terminal_cold(source,q,name,pkt,expected)
        request=[(route(q[3]),*q[4:7])]
        snap=archive.snapshot(epoch)
        packet=snap.prove(request,source.raw)
        wire,_=codec.encode(packet)
        result,metric=metered(counter,lambda:read(material.cuts[-1],request,codec.decode(wire))[0])
        assert result==expected
        checks['BH']=dict(warm_wire=len(wire),hashes=metric,raw_native_codec=len(caps.encode(packet)),
                          server_new_hashes=snap.hashes)
        if not preview and i in (positive,absent) and receipt.is_file():
            signed=caps.encode(source.signature) if type(source.signature[0]) is dict else source.signature
            costs={}
            for kind,query in [('ordinary',q),('grouped',qg)]:
                prior=verified_journal(source.host,source.images[kind],source.receipts[kind])
                tip=[b"BHtip001",receipt.read_bytes(),prior,signed,[],packet]
                delivered,_=codec.encode(tip)
                assert flat.read_protected(kind,source.trust,image,source.images[kind],query,codec.decode(delivered),
                                           source.host,source.notes,read)==expected
                costs[kind]=len(delivered)
            checks['BH']['terminal_cold_bytes']=costs
        return dict(original_question=(q[3].decode(),*q[4:7]),actual_positions=[p for p,_ in expected],rows=checks)
    with sha_meter() as counter:
        comparisons=[one(i,counter) for i in range(len(qs))]
    sums={}
    for mode,trial in [('all',comparisons),('nonempty',[x for x in comparisons if x['actual_positions']]),
                       ('empty',[x for x in comparisons if not x['actual_positions']])]:
        sums[mode]=dict(queries=len(trial),profiles={
            label:dict(bytes=sum(x['rows'][label]['warm_wire'] for x in trial),
                       blocks=sum(x['rows'][label]['hashes']['blocks'] for x in trial),
                       BH_smaller=sum(x['rows']['BH']['warm_wire']<x['rows'][label]['warm_wire'] for x in trial),
                       BH_equal=sum(x['rows']['BH']['warm_wire']==x['rows'][label]['warm_wire'] for x in trial))
            for label in comparisons[0]['rows']})
    signed_genesis,_=codec.encode([b'BHrows01',list(source.raw),caps.encode(source.signature)])
    result=dict(case=case,end=end,flat_receipt_verified=not preview and receipt.is_file(),
                source_status='expected original claims, proof pending' if preview else 'original BI/BG2 receipts verified',
                raw_genesis_bytes=len(signed_genesis),raw_payload_bytes=sum(map(len,source.raw)),
                scope='separate warm reads over all terminal new-tail questions; selected examples also price real cold terminal receipts and signed originals',
                all_tail=sums,comparisons=[comparisons[positive],comparisons[absent]])
    path=home/('prospective-direct-controls.json' if preview else 'direct-native-controls.json')
    path.write_text(json.dumps(result,sort_keys=True)+'\n')
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('case',choices=('sabre','go'))
    cli.add_argument('end',type=int)
    cli.add_argument('--folder',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'))
    cli.add_argument('--preview',action='store_true',help='measure expected views only; no source receipt is claimed')
    args=cli.parse_args()
    print(json.dumps(run(args.case,args.end,args.folder,preview=args.preview),sort_keys=True))
