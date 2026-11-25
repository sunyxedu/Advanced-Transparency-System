"""Run a registered CARRY receipt, a second ordered tree implementation and full cold queries."""

import argparse
import fcntl
from contextlib import closing
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from measure_catalog_stock import observe
from build_ordered_catalog_cut_source import AREA, GUEST
from carry_cut_splice_input import input_for
from catalog_splice_epoch import untouched
from check_flat_sorted_source import env
from check_ordered_catalog_source import AREA as OLD, HOST, PROGRAM as LEGACY, ROOT, field, read_journal, shape
from check_causal_cochange_origin import public
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import query_packet, verify_query
from packed_digit_runs import require
from vindex_external_audit import SourceValues


PROGRAM = AREA/"approved"/(GUEST+".bin")
IMAGE = AREA/"approved"/(GUEST+".id")


def stock(args, folder, label, threads, *, success=True):
    log = folder/(label+".log")
    costs = folder/(label+".resources")
    command = ["/usr/bin/time","-f","%M %U %S %e","-o",costs,HOST,*args]
    with log.open("wb") as sink:
        process = subprocess.Popen(command,env=env(ROOT,threads),stdout=sink,stderr=subprocess.STDOUT)
        proving = args[0] == "prove"
        process_tree = observe(process.pid, lambda: process.poll() is None,
                               interval=0.5 if proving else 0.004,
                               observations=folder/(label+"-observations.jsonl") if proving else None)
        code = process.wait()
    require((code == 0) == success, "unexpected stock result: "+str(log))
    rss,user,kernel,wall = costs.read_text().splitlines()[-1].split()
    message = log.read_text(errors="replace")
    return dict(status=code, **process_tree, max_process_rss_kib=int(rss), cpu_s=float(user)+float(kernel),
                wall_s=float(wall), **{k:int(v) for k,v in re.findall(r"(user_cycles|total_cycles|segments|receipt_bytes)=(\d+)",message)})


def legacy_input(d):
    """Give the previous, unchanged guest every original raw digest and its full peak program."""
    job = bytearray(b"OCinput1" + d.trust.raw_image + field(d.prior))
    labels = [[] for _ in range(d.size)]
    for k,ps in d.names.items():
        for p in ps:
            labels[p].append(k)
    occurrences = []
    base = 0
    with closing(SourceValues(d.archive,existing=True)) as raw:
        for e,stage in enumerate(d.stages):
            end = stage["end"]
            job.extend(pack(">I",end-base))
            size = len(occurrences)
            for p in range(base,end):
                h = raw.subroot(p,1)
                job.extend(h+pack(">I",len(labels[p])))
                for key in labels[p]:
                    job.extend(field(key))
                    occurrences.append((key,p))
            new = d.history[e]
            keep = untouched(size,len(occurrences)-size)
            cursor = sum(v.head.n for v in new[:keep])
            for root in new[keep:]:
                stop = cursor+root.head.n
                positions = {v:i for i,v in enumerate(occurrences[cursor:stop])}
                shape(root,positions,job,[])
                cursor = stop
            require(cursor == len(occurrences), "incomplete legacy control")
            base = end
    return bytes(job)


def receive(case, query, packet):
    """Verify using only public installation, newest authority packet, and the caller's held raw pin."""
    _,trust,_,_,notes = public(case)
    tag,receipt,signed,proof,bodies = decode(packet)
    require(tag == b"OCcold01","wrong enrolled catalogue packet")
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/"receipt"
        path.write_bytes(receipt)
        journal = verified_journal(HOST,IMAGE.read_text().strip(),path)
    views,external = read_journal(journal,trust,signed,notes)
    epoch,n,pin,key,lo,hi,last = query
    require(0 < epoch <= len(views) and views[epoch-1][:2] == (n,pin) and 0 <= lo <= hi <= n,
            "invalid original application cutoff")
    hits = verify_query([v for _,v in views[epoch-1][2]],key,lo,hi,proof,latest=last)
    require(len(hits) == len(bodies) and all(TreeHash.leaf(b) == h for b,(_,h) in zip(bodies,hits,strict=True)),
            "wrong original raw payload")
    return external,[[p,b] for (p,_),b in zip(hits,bodies,strict=True)]


def execute(case, size, threads, repeats):
    d = input_for(case,size)
    folder = AREA/(case+str(d.size))
    folder.mkdir(exist_ok=True,parents=True)
    (folder/"input").write_bytes(d.job)
    (folder/"expected").write_bytes(d.journal)
    old_file = OLD/folder.name/"expected"
    if old_file.exists():
        require(old_file.read_bytes() == d.journal, "different already published original OCcat001")
    legacy = legacy_input(d)
    old_input = OLD/folder.name/"input"
    if old_input.exists():
        require(old_input.read_bytes() == legacy,"different stock legacy input")
    (folder/"legacy.input").write_bytes(legacy)
    pair = {"legacy": (LEGACY, folder/"legacy.input"), "cut": (PROGRAM,folder/"input")}
    performances = {k:[] for k in pair}
    for i in range(repeats):
        for k in pair if i%2 == 0 else reversed(pair):
            which,stream = pair[k]
            out = folder/(k+".journal")
            stats = stock(["execute",which,stream,out,d.parent],folder,k+"-"+str(i),threads)
            require(out.read_bytes() == d.journal, "stock OCcat001 differs")
            performances[k].append(stats)
    verified, signed_size = read_journal(d.journal,d.trust,d.signed,d.notes)
    for stage,roots,view in zip(d.stages,d.history,verified,strict=True):
        require((stage["end"],[(n.head.n,n.head.digest) for n in roots]) == (view[0],view[2]), "different honest release")
    bad = {}
    for k,slot in d.at.items():
        b = bytearray(d.job)
        if k in ("group_indices","permutation"):
            b[slot+4:slot+8] = b[slot:slot+4]
        else:
            b[slot] ^= 1
        bad[k] = bytes(b)
    bad["noncoarsest"] = input_for(case,size,refine=True).job
    bad["late_cut"] = d.job + b"\x00"
    bad["missing_cut"] = d.job[:-1]
    for k,slot in [("parent_image",8),("parent_journal",44+8)]:
        b = bytearray(d.job)
        b[slot] ^= 1
        bad[k] = bytes(b)
    for k,blob in bad.items():
        path = folder/("bad-"+k)
        path.write_bytes(blob)
        stock(["execute",PROGRAM,path,folder/(k+".rejected"),d.parent],folder,"reject-"+k,threads,success=False)
    stock(["execute",PROGRAM,folder/"input",folder/"unlicensed.rejected"],folder,"reject-missing-source",threads,success=False)
    summary = {}
    for k,rows in performances.items():
        require(all((r["user_cycles"],r["segments"]) == (rows[0]["user_cycles"],rows[0]["segments"]) for r in rows),
                "stock execution varied")
        summary[k] = dict(user_cycles=rows[0]["user_cycles"], segments=rows[0]["segments"],
                          median_max_process_rss_kib=median(r["max_process_rss_kib"] for r in rows),
                          median_wall_s=median(r["wall_s"] for r in rows), median_cpu_s=median(r["cpu_s"] for r in rows))
    costs = {key:sum(x[key] for x in d.stages) for key in d.stages[0] if key != "end"}
    costs["cut_native_hashes"] = costs["fresh"] + 2*costs["joins"] + 3*costs["old_pieces"] - 2*costs["old_touched"]
    costs["distinct_names"] = len(d.names)
    # Count native SHA evaluations separately from compression blocks and SDK claim verification.
    shared = (costs["fresh"]-costs["groups"] + costs["tiles"]-d.size.bit_count()
              + sum(stage["end"].bit_count()-1 for stage in d.stages) + 3*len(d.stages) + 2)
    costs["shared_group_raw_chain_hashes"] = shared
    costs["cut_application_hashes"] = costs["cut_native_hashes"] + costs["mapped"] + len(d.names) + shared
    costs["legacy_application_hashes"] = (costs["full_peak_hashes"] + costs["fresh"] + costs["groups"]
                                         + d.size-costs["tiles"] + shared)
    report = dict(summary=summary,samples=performances,stages=d.stages,costs=costs,
                  journal_bytes=len(d.journal), journal_sha256=sha256(d.journal).hexdigest(),signed_head=signed_size,
                  cut_input_bytes=len(d.job),legacy_input_bytes=len(legacy), parent=str(d.parent),
                  parent_bytes=d.parent.stat().st_size, parent_sha256=sha256(d.parent.read_bytes()).hexdigest(),
                  genuine_parent_image=d.trust.raw_image.hex(), cut_image=IMAGE.read_text().strip(),
                  cut_program_bytes=PROGRAM.stat().st_size,legacy_program_bytes=LEGACY.stat().st_size,
                  rejections=[*bad,"missing_assumption"],old_saved_expected_matches=old_file.exists())
    (folder/"execution.json").write_text(json.dumps(report,indent=2)+"\n")
    print(folder.name,json.dumps(summary),flush=True)
    return report


def check_receipt(case,size,threads,prove):
    d = input_for(case,size)
    folder = AREA/(case+str(d.size))
    receipt = folder/"receipt"
    if prove:
        require((folder/"cut.journal").read_bytes() == d.journal, "execute first")
        with (folder/"proof.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            pending = folder/"receipt.pending"
            if not receipt.exists() and not pending.exists():
                data = stock(["prove",PROGRAM,folder/"input",pending,"succinct",d.parent],folder,"prove",threads)
                (folder/"proof.json").write_text(json.dumps(data,indent=2)+"\n")
            if not receipt.exists():
                require(verified_journal(HOST,IMAGE.read_text().strip(),pending) == d.journal,
                        "pending proof failed before atomic release")
                pending.replace(receipt)
    ident = IMAGE.read_text().strip()
    fresh = verified_journal(HOST,ident,receipt)
    require(fresh == d.journal, "resolved source claim differs")
    views,external = read_journal(fresh,d.trust,d.signed,d.notes)
    wrong_id = bytes([int(ident[:2],16)^1]).hex()+ident[2:]
    stock(["verify",wrong_id,receipt,folder/"wrong-id.out"],folder,"wrong-id",threads,success=False)
    stock(["verify",ident,d.parent,folder/"parent-as-certificate.out"],folder,"parent-as-certificate",threads,success=False)
    sample = None
    queries = 0
    with closing(SourceValues(d.archive,existing=True)) as raw:
        for e,(n,pin,_) in enumerate(views):
            active = sorted((sum(p<n for p in ps),k) for k,ps in d.names.items() if ps[0] < n)
            for k in [active[-1][1], active[0][1], b"!!unknown-cut-source!!"]:
                for lo,last in [(0,False),(n//2,False),(0,True)]:
                    positions = [p for p in d.names.get(k,()) if lo <= p < n]
                    if last: positions = positions[-1:]
                    answers = [[p,raw.rows(p)] for p in positions]
                    native = query_packet(d.history[e],k,lo,n,latest=last)
                    question = [e+1,n,pin,k,lo,n,last]
                    wire = [b"OCcold01",receipt.read_bytes(),d.signed,native,[b for _,b in answers]]
                    require(receive(case,question,encode(wire)) == (external,answers),"incorrect signed original answer")
                    if sample is None and answers: sample = question,wire
                    queries += 1
    question,wire = sample
    failures = []
    for k in ["old_pin","native_proof","returned_body","signature"]:
        q,w = deepcopy(question),deepcopy(wire)
        if k == "old_pin": q[2] = bytes(32)
        elif k == "native_proof": w[3] = w[3][:-1]
        elif k == "returned_body": w[4][0] += b"x"
        elif isinstance(w[2][0],dict): w[2][0]["tree_size"] += 1
        else: w[2][0] = bytes(w[2][0])+b"x"
        try:
            receive(case,q,encode(w))
        except (AssertionError,ValueError,EOFError,InvalidSignature,subprocess.CalledProcessError):
            failures.append(k)
        else:
            raise ValueError("accepted bad "+k)
    (folder/"example.request").write_bytes(encode(question))
    (folder/"example.packet").write_bytes(encode(wire))
    report = dict(queries=queries,parent_bytes=d.parent.stat().st_size,signed_size=external,
                  receipt_bytes=receipt.stat().st_size,receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),
                  journal_sha256=sha256(fresh).hexdigest(),negative_queries=failures,negative_receipts=["image","parent"])
    (folder/"verified.json").write_text(json.dumps(report,indent=2)+"\n")
    print(folder.name,json.dumps(report),flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=["execute","prove","verify"])
    cli.add_argument("case",choices=["go","sabre"])
    cli.add_argument("size",type=int)
    cli.add_argument("--threads",type=int,default=2)
    cli.add_argument("--repeats",type=int,default=3)
    a = cli.parse_args()
    if a.action == "execute":
        require(a.repeats > 0,"at least one stock execution required")
        execute(a.case,a.size,a.threads,a.repeats)
    else:
        check_receipt(a.case,a.size,a.threads,a.action=="prove")
