"""Verify a real persistent WASM source from cold boot, then detached version rows and original-key queries."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import external_prefix_caps as caps
import external_vm_prefix as vm
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from source_public_sample import load
import versioned_slot_log as log


def parts(folder):
    paths = sorted(folder.glob("*.part"),key=lambda f:int(f.stem))
    require(paths and [int(f.stem) for f in paths]==list(range(len(paths))),"missing or nonconsecutive execution segments")
    return (f.read_bytes() for f in paths)


def checked_frame(before,policy_id,base,stop,folder,check):
    journal = (folder/"journal").read_bytes()
    require(len(journal)==124 and journal[:40]==b"CPSRC002"+policy_id and
            int.from_bytes(journal[40:48],"big")==base and int.from_bytes(journal[48:56],"big")==stop-base,
            "wrong public source policy or original calendar")
    root,port,total = before,bytes(16),None
    closed = False
    count = cycles = witness_bytes = 0
    for part in parts(folder):
        require(not closed,"extra source segments after publication")
        info = check(part)
        require(bytes.fromhex(info["pre"])==root and vm.port(info["before"])==port,"broken persistent source link")
        if total is None: total = info["input_size"]
        require(total == info["input_size"],"changed original input extent")
        root,port = bytes.fromhex(info["post"]),vm.port(info["after"])
        closed = info["exit"]=="pause"
        require((closed and info["output"] == vm.output_digest(journal).hex() and info["after"]["offset"]==total)
                or (info["exit"]=="split" and info["output"] is None),"unverified source frame")
        cycles += info["cycles"]
        witness_bytes += len(part)
        count += 1
    require(closed,"source did not finish this original interval")
    return log.SourceFrame(before,root,journal),dict(segments=count,user_accelerator_cycles=cycles,bytes=witness_bytes)


def verified_source(a):
    corpus = a.corpus.read_bytes()
    sample = load(corpus,a.verifier,a.ct_log)
    head = json.loads(corpus)["SignedHead"]
    signed_size = head["tree_size"] if a.ct_log else int(b64decode(head,validate=True).splitlines()[1])
    policy_id = sha256(a.wasm.read_bytes()).digest()
    require(sample.base==0 and a.cuts and all(0 <= l < r <= sample.end for l,r in zip([0,*a.cuts[:-1]],a.cuts)),
            "invalid original cutoff")
    profile = vm.Profile.prepare(a.host,a.program,a.output.with_suffix(".profile"))
    require(sha256((a.trace/"profile.bin").read_bytes()).digest()==profile.abi,"changed source ABI")
    with vm.checker(a.host,profile,a.po2) as check:
        boot,boot_work = vm.check_boot(profile,policy_id,parts(a.trace/"0"),check)
        prior = boot.root
        frames,source_work = [],[]
        for j,(lo,hi) in enumerate(zip([0,*a.cuts[:-1]],a.cuts,strict=True),1):
            f,work = checked_frame(prior,policy_id,lo,hi,a.trace/str(j),check)
            frames.append(f); source_work.append(work); prior=f.after
    origin = (a.ct_log or "sum.golang.org").encode()
    source_id = caps.hashed(b"SVRV3201",profile.proof_image,profile.abi,bytes([a.po2]))
    return sample,signed_size,policy_id,profile,boot,boot_work,frames,source_work,origin,source_id


def run(a):
    sample,signed_size,policy_id,profile,boot,boot_work,frames,source_work,origin,source_id=verified_source(a)
    p = log.Profile(origin,policy_id,boot.root,bits=a.bits,depth=a.depth,capacity=a.capacity,source_identity=source_id)
    writer = log.Archive(p,sample.tree,sample.rows)
    frozen = [writer.cut]
    packets,labels,costs = [],[],[]
    with policy(a.reader,a.wasm,policy_id) as mapped:
        for frame,hi in zip(frames,a.cuts,strict=True):
            lo = writer.cut.size
            raw = sample.slice(lo,hi)
            names = [mapped([row])[0] for row in raw]
            labels.extend(names)
            src,heads = manifest.make(policy_id,lo,raw,names,tree_catalogue=True)
            proof = writer.append(frame,src,heads)
            fields = caps.decode(proof)
            costs.append(dict(bytes=len(proof),distinct_keys=len(src.rows),old_slot_queries=len(fields[2]),
                              old_slot_proof_bytes=len(fields[3]),old_wide_rows=len(fields[4]),
                              opaque_old_row_digests=len(fields[5]),posting_extensions=len(fields[6]),
                              emitted_rows=len(fields[8]),increment_proof_bytes=sum(map(len,fields[8]))))
            frozen.append(writer.cut); packets.append(proof)
    detached = p.genesis()
    sample_cut = sample.tree.at(sample.end)
    for want,frame,packet in zip(frozen[1:],frames,packets,strict=True):
        detached = log.verify(p,detached,frame,packet)
        assert detached == want
        verify_consistency(detached.size,sample.end,detached.raw,sample_cut.root,consistency_path(sample_cut,detached.size))
    other = counted = None
    if a.row_parameters or a.hash_belt:
        import run_row_log
        if a.hash_belt:
            import hash_row_forest as engine
            backend = None
        elif a.sis_rows:
            from dyadic_sis import Vector
            import sis_run_forest as engine
            backend = Vector.read(a.row_parameters)
        else:
            from check_static_rsa_vector import read as public_parameters
            backend = public_parameters(a.row_parameters)
            if a.prefix_rows:
                import prefix_run_forest as engine
            elif a.paced_rows:
                import paced_row_forest as engine
            else:
                import immutable_run_forest as engine
        if backend is not None:
            require(backend.identity.hex() == a.row_setup_id, "unexpected row setup")
        variant = run_row_log.PackedProfile if a.packed_versions else run_row_log.Profile
        row_profile = variant(p,backend,a.row_horizon,engine=engine)
        other = run_row_log.Comparison(row_profile,writer,frozen,frames,packets)
        if a.counted_history:
            import counted_occurrence_log as occurrences
            occurrence_profile = occurrences.Profile(row_profile,a.occurrence_horizon)
            counted = occurrences.Archive(occurrence_profile,other,writer,frozen,frames,labels,sample.rows)
            if a.sis_rows and a.packed_versions:
                from sis_root_emitter import RawEmitter
                projector = RawEmitter(occurrence_profile)
                assert projector.cut == counted.by_size[0]
                for frame,end in zip(frames,a.cuts,strict=True):
                    start = projector.cut.directory.size
                    assert projector.append(frame,sample.slice(start,end),labels[start:end]) == counted.by_size[end]
    keys = sorted({k for group in labels for k in group})[:24]+[b"absent-verified-slot-log.example"]
    checks = max_anchors = query_bytes = raw_payload = raw_bridge_bytes = max_query = 0
    for cut in frozen:
        for requested in range(cut.size+1):
            original = sample.tree.at(requested).root
            bridge = consistency_path(sample.tree.at(cut.size),requested)
            for key in keys:
                for lo in {0,requested//2,requested}:
                    truth = tuple((i,sample.rows[i]) for i in range(lo,requested) if key in labels[i])
                    for latest in (False,True):
                        packet = writer.query(cut,key,lo,requested,latest)
                        want = truth[-1:] if latest else truth
                        assert log.read_original(p,cut,requested,original,bridge,key,lo,requested,latest,packet) == want
                        if other:
                            assert other.query(cut,requested,original,bridge,key,lo,requested,latest,packet) == want
                        if counted:
                            proof = counted.query(cut,key,lo,requested,latest)
                            assert occurrences.read_original(counted.p,counted.by_size[cut.size],requested,original,bridge,
                                                             key,lo,requested,latest,proof) == want
                            query_fields = caps.decode(proof)
                            max_anchors = max(max_anchors,len(query_fields[3]))
                            query_bytes += len(proof)
                            max_query = max(max_query,len(proof))
                            raw_payload += sum(len(v[1]) for v in query_fields[4])
                            raw_bridge_bytes += 32*len(bridge)
                        checks += 1
    result = dict(origin=origin.decode(),original_signed_size=signed_size,authenticated_sample_size=sample.end,
                  original_cuts=a.cuts,raw=frozen[-1].raw.hex(),
                  saved_rows=frozen[-1].row_count,used_slots=frozen[-1].used,source_image=profile.proof_image.hex(),
                  bootstrap=boot_work,source=source_work,directory=costs,detached_historical_queries=checks)
    if other:
        result["immutable_run_rows"] = dict(suite=other.profile.suite.hex(),setup=a.row_setup_id,packed_versions=a.packed_versions,
                paced=a.paced_rows or a.prefix_rows or a.sis_rows,sis=a.sis_rows,hash_belt=a.hash_belt,
                directory=other.costs,detached_historical_queries=checks,
                checkpoint=other.by_size[frozen[-1].size].wire(other.profile.suite).hex())
        if a.prefix_rows or a.sis_rows or a.hash_belt:
            pairs = replays = 0
            for j, later in enumerate(frozen):
                for i, earlier in enumerate(frozen[:j+1]):
                    first, last = other.by_size[earlier.size], other.by_size[later.size]
                    proof = other.archive_prefix(sample.tree,first.size,last.size)
                    run_row_log.check_archive_prefix(other.profile,first,last,proof)
                    # The validated WASM frames are input to the separate deterministic semantic relation.
                    reached = first
                    for frame, packet in zip(frames[i:j],other.packets[i:j],strict=True):
                        reached = log.verify(other.profile,reached,frame,packet)
                        replays += 1
                    assert reached == last
                    pairs += 1
            result["immutable_run_rows"].update(native_arbitrary_pairs=pairs, semantic_transitions_in_pair_replays=replays)
    if counted:
        report = dict(suite=counted.p.context.hex(), occurrences=len(counted.records), detached_key_windows=checks,
                      most_event_anchors=max_anchors,query_bytes=query_bytes,returned_payload_bytes=raw_payload,
                      extra_raw_bridge_digest_bytes=raw_bridge_bytes,largest_query_bytes=max_query,
                      transition_bytes=sum(map(len,counted.packets)))
        if a.sis_rows and a.packed_versions:
            engines = (projector.rows,projector.pages.store,projector.events)
            report.update(column_only_checkpoints=1+len(frames),public_message_column_bytes=projector.columns.public_bytes,
                          column_applications=sum(v.column_applications for v in engines),
                          native_run_additions=sum(v.joins for v in engines))
        if a.prefix_rows or a.sis_rows or a.hash_belt:
            pairs = replays = prefix_bytes = 0
            for j,later in enumerate(frozen):
                for i,earlier in enumerate(frozen[:j+1]):
                    first,last = counted.by_size[earlier.size],counted.by_size[later.size]
                    proof = counted.archive_prefix(sample.tree,earlier.size,later.size)
                    occurrences.check_archive_prefix(counted.p,first,last,proof)
                    prefix_bytes += len(proof)
                    reached = first
                    for frame,packet in zip(frames[i:j],counted.packets[i:j],strict=True):
                        reached = occurrences.verify(counted.p,reached,frame,packet)
                        replays += 1
                    assert reached == last
                    pairs += 1
            report.update(native_arbitrary_pairs=pairs,semantic_transitions_in_pair_replays=replays,total_prefix_bytes=prefix_bytes)
        result["counted_occurrences"] = report
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("corpus","verifier","reader","wasm","host","program","trace","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--ct-log",choices=("sabre","argon"))
    parser.add_argument("--cuts",type=int,nargs="+",required=True)
    parser.add_argument("--po2",type=int,default=19)
    parser.add_argument("--bits",type=int,default=3)
    parser.add_argument("--depth",type=int,default=3)
    parser.add_argument("--capacity",type=int,default=16)
    parser.add_argument("--row-parameters",type=Path)
    parser.add_argument("--row-setup-id")
    parser.add_argument("--row-horizon",type=int,default=256)
    parser.add_argument("--packed-versions",action="store_true")
    algo=parser.add_mutually_exclusive_group()
    algo.add_argument("--paced-rows",action="store_true")
    algo.add_argument("--prefix-rows",action="store_true")
    algo.add_argument("--sis-rows",action="store_true")
    algo.add_argument("--hash-belt",action="store_true")
    parser.add_argument("--counted-history",action="store_true")
    parser.add_argument("--occurrence-horizon",type=int,default=512)
    args=parser.parse_args()
    if args.hash_belt and (args.row_parameters or args.row_setup_id):
        parser.error("the hash-only belt takes no algebraic setup")
    if (args.packed_versions or args.paced_rows or args.prefix_rows or args.sis_rows or args.counted_history) and not (args.row_parameters or args.hash_belt):
        parser.error("the selected row archive requires public row parameters")
    run(args)
