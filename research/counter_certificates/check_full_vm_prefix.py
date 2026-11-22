"""Read an original signed log using detached, fully segmented source and directory computations."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import checkpoint_service as service
import compact_checkpoint_query as cold
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from external_prefix_work import WorkAtoms
import external_vm_prefix as vm
from prefix_compaction_cost import BalancedRentOrBuy, weighted_optimum
from rfc_catalog_query import consistency_path, verify_consistency
from source_public_sample import load
import weighted_prefix_archive


def run(a):
    sample = load(a.corpus.read_bytes(),a.verifier,a.ct_log)
    assert sample.base == 0
    policy_id = sha256(a.wasm.read_bytes()).digest()
    source = vm.Profile.prepare(a.host,a.source_program,a.output.with_suffix(".source-profile"))
    directory = vm.Profile.prepare(a.host,a.directory_program,a.output.with_suffix(".directory-profile"))
    boot = boot_cost = None
    offset = int(a.interpreted)
    if a.interpreted:
        folder = a.source_trace/"0"
        entries = sorted(folder.glob("*.part"),key=lambda f:int(f.stem))
        with vm.checker(a.host,source,a.po2) as check:
            boot, boot_cost = vm.check_boot(source,policy_id,(f.read_bytes() for f in entries),check)
    if bool(a.group_plan) != bool(a.original_cuts):
        raise ValueError("a planned cover needs its independently supplied original cut sizes")
    relation = vm.Relation((a.ct_log or "sum.golang.org").encode(),policy_id,a.mode,source,directory,a.po2,
                           boot=boot,original_cuts=a.original_cuts,tree_catalogue=a.tree_catalogue)
    ctx = relation.context
    folders = [a.source_trace,a.directory_trace]
    for f,p in zip(folders,[source,directory],strict=True):
        assert sha256((f/"profile.bin").read_bytes()).digest() == p.abi
    states, packets, bodies = [relation.empty], [], []
    i = 0
    while (folders[0]/str(i+offset)).is_dir():
        dirs = [folders[0]/str(i+offset),folders[1]/str(i)]
        end, body = relation.build(states[-1],dirs)
        states.append(end)
        bodies.append(body)
        i += 1
    assert i and not (folders[1]/str(i)).is_dir()
    weights = [len(caps.decode(body)) for body in bodies] if a.group_plan else []
    starts = [None]*i
    if a.group_plan:
        sizes = (0,*a.original_cuts)
        assert tuple(s.size for s in states) == sizes
        if a.group_plan == "optimal":
            _, starts = weighted_optimum(weights,a.group_limit)
    def make_archive():
        if a.group_plan:
            return weighted_prefix_archive.Archive(ctx,relation.view(relation.empty),
                       lambda span,atoms:boundaries.fine_evidence(span,atoms,states,sample.tree),group_limit=a.group_limit)
        return caps.Archive(ctx,relation.view(relation.empty),witness_bound=True,atom_codec=WorkAtoms)
    archive = make_archive()
    online = BalancedRentOrBuy(a.group_limit) if a.group_plan == "online" else None
    work = []
    for end, body, start in zip(states[1:],bodies,starts,strict=True):
        if a.group_plan:
            if online is not None:
                start, expected = online.append(len(caps.decode(body)))
            group = archive.append(relation.view(end),body,start=start)
            if online is not None:
                assert group.header.mass == expected
            work.append((group.header.span.lo,group.header.mass,len(archive.groups)))
        else:
            archive.append(relation.view(end),body)
        headers = [g.header for g in archive.groups]
        packets.append(archive.publish(boundary=boundaries.evidence(headers,states,sample.tree)))
    del archive
    signed = sample.tree.at(sample.end).root
    def check_boundaries(headers, data):
        return boundaries.check(ctx,headers,data,state_type=vm.View)
    def verify(packet, n, readers):
        options = {}
        if a.group_plan:
            def fine(h,atoms,data):
                return boundaries.fine_check(ctx,h,atoms,data,sizes.__getitem__,state_type=vm.View)
            options = dict(group_limit=a.group_limit,fine_check=fine)
        return caps.verify(ctx,relation.view(relation.empty),n,packet,relation.checked(readers),
                           atom_codec=WorkAtoms,check_boundaries=check_boundaries,**options)
    with ExitStack() as stack:
        readers = [stack.enter_context(vm.checker(a.host,p,a.po2)) for p in (source,directory)]
        for n,(state,packet) in enumerate(zip(states[1:],packets,strict=True),1):
            assert verify(packet,n,readers) == relation.view(state)
            verify_consistency(state.size,sample.end,state.raw,signed,consistency_path(sample.tree.at(sample.end),state.size))

    # The packet is not accepted solely because its endpoint is authentic. Recommit the
    # complete first macro after changing the asserted source journal or an initial call flag.
    failures = 0
    for kind in ("journal","restart"):
        parts = caps.decode(bodies[0])
        if kind == "journal":
            for item in parts:
                frame = caps.decode(item[1])
                if frame[0] == 0 and frame[-1]:
                    forged = bytearray(frame[-1])
                    forged[-1] ^= 1
                    frame[-1] = bytes(forged)
                    item[1] = caps.encode(frame)
                    break
            else:
                raise AssertionError("missing source exit")
        else:
            frame = caps.decode(parts[-1][1])
            frame[1] = not frame[1]
            parts[-1][1] = caps.encode(frame)
        wrong = make_archive()
        wrong.append(relation.view(states[1]),caps.encode(parts))
        headers = [g.header for g in wrong.groups]
        bad = wrong.publish(boundary=boundaries.evidence(headers,states,sample.tree))
        with ExitStack() as stack:
            readers = [stack.enter_context(vm.checker(a.host,p,a.po2)) for p in (source,directory)]
            try:
                verify(bad,1,readers)
            except ValueError:
                failures += 1
            else:
                raise AssertionError("accepted changed machine attestation")

    # Independently compare exact historical answers to the original WASM host.
    reference = service.Archive(a.mode,policy_id,Random(637),raw_view=(sample.tree,sample.rows))
    labels = []
    reset_changes = 0
    with policy(a.reader,a.wasm,policy_id) as original:
        for end in [s.size for s in states[1:]]:
            base = reference.state.size
            raw = sample.slice(base,end)
            names = []
            for record in raw:
                names.extend(original([record]))
            labels.extend(names)
            m,rows = manifest.make(policy_id,base,raw,names,tree_catalogue=a.tree_catalogue)
            reference.ingest(m,rows,m.statement(),stride=None if a.bulk_directory else 1)
            if a.check_reset and base:
                reset = []
                with policy(a.reader,a.wasm,policy_id) as restarted:
                    for record in raw:
                        reset.extend(restarted([record]))
                alt, _ = manifest.make(policy_id,base,raw,reset,tree_catalogue=a.tree_catalogue)
                reset_changes += alt.statement() != m.statement()
    assert not a.check_reset or reset_changes
    final = states[-1].logical
    assert final == reference.state
    keys = sorted({key for group in labels for key in group})[:24]+[b"absent-external-vm.example."]
    queries = 0
    for pin in range(final.size+1):
        original = sample.tree.at(pin).root
        for key in keys:
            for low in {0,pin//2,pin}:
                truth = tuple((j,sample.rows[j]) for j in range(low,pin) if key in labels[j])
                for latest in (False,True):
                    data = cold.encode(reference,pin,key,low,pin,latest)
                    assert cold.read(reference.p,a.mode,final,pin,original,key,low,pin,latest,data) == (truth[-1:] if latest else truth)
                    queries += 1
    stats = []
    for folder, start in zip(folders,[offset,0],strict=True):
        rows = [r for j in range(start,start+i) for r in json.loads((folder/str(j)/"segments.json").read_bytes())]
        stats.append(dict(segments=len(rows),instructions_and_accelerator_cycles=sum(r["cycles"] for r in rows),
                          paging_cycles=sum(r["paging"] for r in rows),opened_pages=sum(r["pages"] for r in rows),
                          siblings=sum(r["siblings"] for r in rows),max_metered_work=max(r["cycles"]+r["paging"] for r in rows)))
    result = dict(origin=(a.ct_log or "sum.golang.org"),records=final.size,signed_size=sample.signed_size, verified_sample_size=sample.end,
                  frames=i,po2=a.po2,source=stats[0],directory=stats[1],mode=a.mode,
                  historical_original_queries=queries,recommitted_false_claims_rejected=failures,
                  final_root=final.raw.hex(),final_directory=final.mapping.hex(),final_packet_bytes=len(packets[-1]),
                  source_image=source.proof_image.hex(),directory_image=directory.proof_image.hex(),
                  proof_backend="full-disclosure sampled words with authenticated sparse RV32 execution",
                  interpreted_policy=a.interpreted,bootstrap=boot_cost,changed_source_statements_if_reset=reset_changes)
    if a.bulk_directory:
        result["joint_batch_directory"] = True
    if a.group_plan:
        result["group_schedule"] = dict(policy=a.group_plan,budget=a.group_limit,raw_sizes=a.original_cuts,
                                       block_work=weights,group_starts=[x[0] for x in work],
                                       checks=sum(x[1] for x in work),peak_headers=max(x[2] for x in work),
                                       offline_minimum=weighted_optimum(weights,a.group_limit)[0])
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("corpus","verifier","reader","wasm","host","source_program","directory_program","source_trace",
                 "directory_trace","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct-log", choices=("argon","sabre"))
    p.add_argument("--mode",type=int,choices=(4,9),default=9)
    p.add_argument("--po2",type=int,default=17)
    p.add_argument("--interpreted",action="store_true")
    p.add_argument("--check-reset",action="store_true")
    p.add_argument("--tree-catalogue",action="store_true")
    p.add_argument("--bulk-directory",action="store_true")
    p.add_argument("--group-plan",choices=("weighted","optimal","online"))
    p.add_argument("--group-limit",type=int,default=64)
    p.add_argument("--original-cuts",type=int,nargs="+")
    run(p.parse_args())
