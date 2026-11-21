"""Check the same cold source, graph endpoint, exact issuance and raw windows at several cuts."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from causal_graph_cells import Rules, Resource
import causal_graph_log as graph
from causal_graph_source import Stamp, consume
from causal_graph_receipt import Certificate
from check_ct_certified_service import policy
from check_versioned_original_source import verified_source
import checkpoint_manifest as manifest
import external_prefix_caps as caps
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import fork_checkpoint as carried
from monotone_graph import verify
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency
from source_public_sample import load
from versioned_slot_log import SourceFrame


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError('incorrect causal graph evidence accepted')


def fixture():
    names = [[], [b'k'], [b'k',b'left',b'k'], [], [b'right'], [b'k'], [b'left'], [b'k'], []]
    rows = [b'original record ' + bytes([i]) for i in range(len(names))]
    tree = Directory(TreeHash, True)
    for row in rows:
        tree.append_leaf(TreeHash.leaf(row))
    p = Rules(b'local-fixture', sha256(b'fixture projection').digest(), sha256(b'initial machine').digest(),
              sha256(b'original program').digest(), 6)
    frames, cuts = [], [1, 3, 5, 7, 8, 9]
    start, before = 0, p.initial_vm
    for end in cuts:
        src, _ = manifest.make(p.policy,start,rows[start:end],names[start:end],tree_catalogue=True)
        after = sha256(before+bytes([end])).digest()
        frames.append(SourceFrame(before,after,src.statement()))
        start, before = end, after
    return p, tree, rows, names, frames, cuts, dict(source_mode='synthetic')


def original(a):
    if getattr(a,'prefix_receipt',None):
        require(not a.receipts and not a.paused and a.image and a.receipt_host and a.cuts,
                'use one authenticated original prefix')
        data=a.corpus.read_bytes()
        sample=load(data,a.verifier,a.ct_log)
        require(sample.base==0 and all(0<=lo<hi<=sample.end for lo,hi in zip([0,*a.cuts[:-1]],a.cuts)),
                'incorrect carried source boundaries')
        policy_id=sha256(a.wasm.read_bytes()).digest()
        image=bytes.fromhex(a.image.read_text().strip())
        latest=verified_journal(a.receipt_host,image.hex(),a.prefix_receipt)
        chain=carried.EMPTY_CHAIN
        labels,frames=[],[]
        with policy(a.reader,a.wasm,policy_id) as mapper:
            for lo,hi in zip([0,*a.cuts[:-1]],a.cuts,strict=True):
                rows=sample.rows[lo:hi]
                names=mapper(rows)
                src,_=manifest.make(policy_id,lo,rows,names)
                journal=src.statement()
                after=carried.append(chain,journal)
                frames.append(SourceFrame(chain,after,journal))
                chain=after
                labels.extend(names)
                verify_consistency(hi,sample.end,sample.tree.at(hi).root,sample.tree.at(sample.end).root,
                                   consistency_path(sample.tree.at(sample.end),hi))
        require(latest==carried.source_journal(policy_id,a.cuts[-1],len(frames),chain),
                'different cumulative raw manifests or calendar')
        signed=json.loads(data)['SignedHead']
        size=signed['tree_size'] if a.ct_log else int(b64decode(signed,validate=True).splitlines()[1])
        p=Rules((a.ct_log or 'sum.golang.org').encode(),policy_id,carried.EMPTY_CHAIN,image,a.bits)
        return p,sample.tree,sample.rows,labels,frames,a.cuts,dict(
            source_mode='verified original cumulative halt receipt',external_signed_size=size,verified_sample=sample.end,
            policy=policy_id.hex(),source_image=image.hex(),source_receipt_bytes=a.prefix_receipt.stat().st_size)
    if a.receipts or a.paused:
        require(a.image and a.receipt_host and not (a.receipts and a.paused)
                and len(a.receipts or a.paused) == len(a.cuts), 'missing independently pinned source setup')
        data = a.corpus.read_bytes()
        sample = load(data, a.verifier, a.ct_log)
        policy_id = sha256(a.wasm.read_bytes()).digest()
        image = bytes.fromhex(a.image.read_text().strip())
        if a.paused:
            require(a.pause_host, 'missing complete paused-claim verifier')
            subprocess.run([a.pause_host,'verify',image.hex(),*a.paused],check=True,capture_output=True)
            initial = image
            frames = [SourceFrame((d/'pre').read_bytes(), (d/'post').read_bytes(), (d/'journal').read_bytes()) for d in a.paused]
            info = dict(source_mode='verified original paused machine states',
                        source_receipt_bytes=sum((d/'source.receipt').stat().st_size for d in a.paused))
        else:
            initial = sha256(b'MGstateless1'+image).digest()
            frames = [SourceFrame(initial, initial, verified_journal(a.receipt_host,image.hex(),proof)) for proof in a.receipts]
            info = dict(source_mode='verified original block receipts', source_receipt_bytes=sum(p.stat().st_size for p in a.receipts))
        signed = json.loads(data)['SignedHead']
        signed_size = signed['tree_size'] if a.ct_log else int(b64decode(signed,validate=True).splitlines()[1])
        origin = (a.ct_log or 'sum.golang.org').encode()
    else:
        sample, signed_size, policy_id, _, boot, boot_work, frames, work, origin, image = verified_source(a)
        initial = boot.root
        info = dict(source_mode='checked original continuing VM traces', boot=boot_work, frames=work)
    require(sample.base == 0 and all(0 <= lo < hi <= sample.end for lo, hi in zip([0,*a.cuts[:-1]], a.cuts)),
            'unsupported original cut sequence')
    p = Rules(origin, policy_id, initial, image, a.bits)
    labels = []
    with policy(a.reader, a.wasm, policy_id) as m:
        for lo, hi in zip([0,*a.cuts[:-1]], a.cuts):
            rows = sample.rows[lo:hi]
            labels.extend(m(rows) if a.receipts else [m([row])[0] for row in rows])
    for pos in a.cuts:
        verify_consistency(pos,sample.end,sample.tree.at(pos).root,sample.tree.at(sample.end).root,
                           consistency_path(sample.tree.at(sample.end),pos))
    info.update(external_signed_size=signed_size, verified_sample=sample.end, source_image=image.hex(), policy=policy_id.hex())
    return p, sample.tree, sample.rows, labels, frames, a.cuts, info


def exercise(p, tree, raw, names, frames, cuts, save=None, certificate=None, single=False):
    archive = graph.Archive(p, tree, [])
    stamp = Stamp.from_cut(0,p.genesis)
    known = archive.roots[0]
    direct = []
    for end, frame in zip(cuts, frames, strict=True):
        start = stamp.size
        archive.records.extend(raw[start:end])
        cut = archive.append(frame, names[start:end])
        stamp, _ = consume(p, stamp, frame, archive.sources[-1])
        assert stamp == Stamp.from_cut(len(archive.cuts)-1, cut)
        verify(p, known, archive.graph.root, archive.patches[-1])
        known = archive.graph.root
        key = next((name for group in names[start:end] for name in group), b'absent-key')
        proof = archive.query(stamp.index,key,0,end,False)
        want = tuple((i,raw[i]) for i in range(end) if key in names[i])
        assert graph.read(p,known,stamp,end,tree.at(end).root,(),key,0,end,False,proof) == want
        direct.append((known,stamp,key,proof,want))
    joined = archive.since(0)
    verify(p, archive.roots[0], known, joined)
    if certificate:
        assert certificate.root == known and certificate.terminal == archive.cuts[certificate.last]
    for i in range(len(archive.roots)):
        verify(p, archive.roots[i], known, archive.since(i))
    for root, source, key, packet, want in direct:
        assert graph.read(p,root,source,source.size,source.raw,(),key,0,source.size,False,packet) == want
    cases = emitted = payload = wire = bridge_bytes = 0
    cold_cases = 0
    single_wire = clipped_one = clipped_multi = clipped_rfc = 0
    answers = sha256()
    labels = sorted({key for group in names for key in group})[:24]+[b'absent-verified-slot-log.example']
    for i, (cut, src) in enumerate(zip(archive.cuts, archive.stamps, strict=True)):
        for size in range(cut.size+1):
            raw_root = tree.at(size).root
            bridge = consistency_path(tree.at(cut.size),size)
            for label in labels:
                for low in sorted({0,size//2,size}):
                    original = tuple((j,raw[j]) for j in range(low,size) if label in names[j])
                    for latest in (False, True):
                        want = original[-1:] if latest else original
                        packet = archive.query(i,label,low,size,latest)
                        assert graph.read(p,known,src,size,raw_root,bridge,label,low,size,latest,packet,
                                          issued=graph.checkpoint(p,i,cut)) == want
                        if certificate and i <= certificate.last:
                            assert certificate.read(p,i,size,raw_root,bridge,label,low,size,latest,packet,
                                                    issued=graph.checkpoint(p,i,cut)) == want
                            cold_cases += 1
                        if single:
                            short = archive.query(i,label,low,size,latest,single=True)
                            assert graph.read(p,known,src,size,raw_root,bridge,label,low,size,latest,short,
                                              issued=graph.checkpoint(p,i,cut)) == want
                            single_wire += len(short)
                            if certificate:
                                assert certificate.read(p,i,size,raw_root,bridge,label,low,size,latest,short) == want
                                final = certificate.last
                                to_final = consistency_path(tree.at(certificate.terminal.size),size)
                                for use_one in (False,True):
                                    clipped = archive.query(final,label,low,size,latest,single=use_one,include_cut=False)
                                    assert certificate.read(p,final,size,raw_root,to_final,label,low,size,latest,clipped) == want
                                    if use_one:
                                        clipped_one += len(clipped)
                                    else:
                                        clipped_multi += len(clipped)
                                clipped_rfc += 32*len(to_final)
                        answers.update(caps.encode([i,size,label,low,latest,want]))
                        cases += 1
                        emitted += len(want)
                        payload += sum(len(v) for _, v in want)
                        wire += len(packet)
                        bridge_bytes += len(bridge)*32
    for addr, cell in archive.graph.cells.items():
        p.check(addr,cell,archive.graph.cells)
    last = archive.cuts[-1]
    # Even a real previously authenticated body cannot lose its first-spend fact.
    r = next((Resource.parse(v) for addr,v in archive.graph.cells.items() if addr < p.stride and Resource.parse(v).spender), None)
    if r is not None:
        reject(lambda: archive.graph.update({r.row.ordinal:Resource(r.row,r.creator).wire()}))
    reject(lambda: graph.read(p,known,stamp,last.size,last.raw,(),labels[-1],0,last.size,True,
                              archive.query(stamp.index,labels[-1],0,last.size,True),issued=bytes(32)))
    if save:
        save.mkdir(parents=True, exist_ok=True)
        (save/'scope.bin').write_bytes(p.scope)
        (save/'initial-vm.bin').write_bytes(p.initial_vm)
        (save/'initial-root.bin').write_bytes(archive.roots[0])
        (save/'final-root.bin').write_bytes(known)
        (save/'merged.bin').write_bytes(joined)
        for i, (src, patch, f) in enumerate(zip(archive.sources,archive.patches,frames,strict=True),1):
            (save/f'source-{i}.cbor').write_bytes(src)
            (save/f'journal-{i}.bin').write_bytes(f.journal)
            (save/f'patch-{i}.bin').write_bytes(patch)
            (save/f'root-{i}.bin').write_bytes(archive.roots[i])
            (save/f'cut-{i}.bin').write_bytes(archive.cuts[i].wire())
            (save/f'selected-{i}.bin').write_bytes(archive.graph.opening([p.at(2,i)]))
    result = dict(cuts=cuts, cases=cases, immediate=len(direct), exact_issued_windows=cases, returned_records=emitted,
                raw_payload_bytes=payload, query_packet_bytes=wire, raw_consistency_bytes=bridge_bytes,
                raw=last.raw.hex(), root=known.hex(), answers=answers.hexdigest(), graph_bits=p.bits,
                total_changed_cells=sum(map(len,archive.deltas)), surviving_cells=len(archive.graph.cells),
                live_accumulator_nodes=len(archive.graph.nodes), previous_patches=sum(map(len,archive.patches)),
                from_genesis_patch=len(joined), source_adapter_bytes=sum(map(len,archive.sources)),
                cold_receipt_windows=cold_cases)
    if single:
        result['one_boundary'] = dict(exact_issued_bytes=single_wire, shared_multi_bytes=wire,
                                      known_terminal_single_bytes=clipped_one, known_terminal_multi_bytes=clipped_multi,
                                      known_terminal_rfc_bytes=clipped_rfc)
    return result


def main():
    cli = argparse.ArgumentParser()
    for arg in ('corpus', 'verifier', 'reader', 'wasm', 'host', 'program', 'trace', 'output', 'save', 'image',
                'receipt-host', 'graph-id', 'graph-receipt', 'pause-host', 'cap-id', 'source-part-id'):
        cli.add_argument('--'+arg, type=Path)
    cli.add_argument('--receipts', nargs='+', type=Path)
    cli.add_argument('--prefix-receipt',type=Path)
    cli.add_argument('--paused', nargs='+', type=Path)
    cli.add_argument('--cuts', nargs='+', type=int)
    cli.add_argument('--ct-log', choices=('sabre','argon'))
    cli.add_argument('--po2', type=int, default=19)
    cli.add_argument('--bits', type=int, default=6)
    cli.add_argument('--single',action='store_true')
    a = cli.parse_args()
    p, tree, rows, names, frames, cuts, metadata = original(a) if a.corpus else fixture()
    certificate = None
    if a.graph_receipt:
        graph_id = a.graph_id.read_text().strip()
        if a.cap_id:
            certificate = Certificate.verify_cap(p,a.graph_receipt,a.receipt_host,a.cap_id.read_text().strip(),graph_id,
                                                 a.source_part_id.read_text().strip(),2 if a.prefix_receipt else int(bool(a.paused)))
        else:
            certificate = Certificate.verify(p,a.graph_receipt,a.receipt_host,graph_id)
    result = exercise(p, tree, rows, names, frames, cuts, a.save, certificate, a.single) | metadata
    if certificate:
        result.update(graph_receipt_bytes=a.graph_receipt.stat().st_size, graph_image=a.graph_id.read_text().strip(),
                      certified_source_through=certificate.terminal.size)
        if a.cap_id:
            result.update(cap_image=a.cap_id.read_text().strip(), source_part_image=a.source_part_id.read_text().strip())
    out = json.dumps(result, indent=2)+'\n'
    if a.output:
        a.output.write_text(out)
    print(out, end='')


if __name__=='__main__':
    main()
