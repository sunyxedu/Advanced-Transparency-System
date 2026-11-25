"""Compare byte-identical query evidence under the two separate, registered catalogue images."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import catalog_output_conditioned as output
from build_ordered_catalog_cut_source import AREA
from carry_cut_splice_input import input_for
from check_causal_cochange_origin import public
from check_ordered_catalog_cut_source import IMAGE
from check_ordered_catalog_source import AREA as ORIGINAL, HOST, ID as LEGACY, read_journal
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode, encode
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best, unpack
from ordered_catalog_receipt import query_packet, verify_query
from packed_digit_runs import require
from vindex_external_audit import SourceValues


def read(case, backend, request, packet):
    _,trust,_,_,notes = public(case)
    image = IMAGE if backend == "cut" else LEGACY
    tag,receipt,signature,proof,bodies = unpack(packet)
    require(tag in (b"OCdirect",b"OCknown1"), "wrong native query mode")
    with TemporaryDirectory() as tmp:
        source = Path(tmp)/"receipt"
        source.write_bytes(receipt)
        journal = verified_journal(HOST,image.read_text().strip(),source)
    views,signed = read_journal(journal,trust,signature,notes,compact=True)
    e,n,pin,k,lo,hi,last = request
    require(type(e) is int and 0 < e <= len(views) and views[e-1][:2] == (n,pin)
            and type(last) is bool and 0 <= lo <= hi <= n, "wrong original query")
    roots = [h for _,h in views[e-1][2]]
    leaves = [TreeHash.leaf(b) for b in bodies]
    if tag == b"OCdirect":
        hits = verify_query(roots,k,lo,hi,proof,latest=last)
    else:
        hits = output.read(roots,k,lo,hi,proof,latest=last,raw_digests=leaves)
    require([h for _,h in hits] == leaves, "wrong original output bodies")
    return [signed,[[p,b] for (p,_),b in zip(hits,bodies,strict=True)]]


def run():
    case, n = "sabre",464
    original = ORIGINAL/"sabre464"
    folder = AREA/"sabre464"
    d = input_for(case,n)
    sources = {"legacy": (original/"receipt").read_bytes(),"cut": (folder/"receipt").read_bytes()}
    compact = {k: best_transport(receipt)[0] for k,receipt in sources.items()}
    results = []
    with closing(SourceValues(d.archive,existing=True)) as raw:
        for qpath in sorted((original/"crossover").glob("*/query")):
            q = decode(qpath.read_bytes())
            e,end,pin,k,lo,hi,last = q
            controls = json.loads((qpath.parent/"controls.json").read_bytes())
            bplus = json.loads((qpath.parent/"bplus.json").read_bytes())
            disks = folder/"crossover"/qpath.parent.name
            disks.mkdir(parents=True,exist_ok=True)
            (disks/"query").write_bytes(encode(q))
            # Verify the authority using the same archived original signed consistency link.
            signature = unpack((qpath.parent/"carry.wire").read_bytes())[2]
            views,signed = read_journal(d.journal,d.trust,signature,d.notes,compact=True)
            require(views[e-1][:2] == (end,pin),"changed original raw cutoff")
            ps = [p for p in d.names.get(k,()) if lo <= p < hi]
            if last: ps = ps[-1:]
            bodies = [raw.rows(p) for p in ps]
            heads = d.history[e-1]
            direct = query_packet(heads,k,lo,hi,latest=last)
            known = output.query(heads,k,lo,hi,ps[-1] if last and ps else None,[TreeHash.leaf(b) for b in bodies])
            gold = [signed,[[p,b] for p,b in zip(ps,bodies,strict=True)]]
            expected = sha256(encode(gold)).hexdigest()
            require(controls["raw"]["answers_sha256"] == controls["carry"]["answers_sha256"] == expected
                    and bplus["bplus"]["answers_sha256"] == expected, "changed independent cold query answer")
            report = dict(cohort=qpath.parent.name,answer_sha256=expected,request_bytes=len(encode(q)),
                          answer_rows=len(ps),returned_body_bytes=sum(map(len,bodies)),
                          raw_replay_bytes=controls["raw"]["bytes"],bare_carry_bytes=controls["carry"]["bytes"],
                          bplus_bytes=bplus["bplus"]["bytes"])
            for k,receipt in sources.items():
                choices = []
                for mode,proof in ((b"OCdirect",direct),(b"OCknown1",known)):
                    wire,codec = best([mode,receipt,signature,proof,bodies],compact[k])
                    choices.append((len(wire),mode.decode(),wire,codec))
                length,mode,wire,codec = min(choices,key=lambda r:r[0])
                (disks/(k+".wire")).write_bytes(wire)
                start = perf_counter()
                child = subprocess.run([sys.executable,__file__,"read",case,k,str(disks/"query")],
                                       input=wire,capture_output=True,check=True)
                seconds = perf_counter()-start
                require(decode(child.stdout)==gold, "actual detached reader changed the answer")
                report[k] = dict(bytes=length,round_trip_bytes=length+report["request_bytes"],mode=mode,
                                 codec=codec,cold_seconds=seconds,wire_sha256=sha256(wire).hexdigest(),
                                 receipt_bytes=len(receipt),alternatives={tag:s for s,tag,_,_ in choices})
            (disks/"verified.json").write_text(json.dumps(report,indent=2)+"\n")
            results.append(report)
    require(len(results)==5, "not every original public window was checked")
    (folder/"crossover"/"verified.json").write_text(json.dumps(results,indent=2)+"\n")
    print([(r["cohort"],r["legacy"]["bytes"],r["cut"]["bytes"],r["raw_replay_bytes"]) for r in results])


if __name__ == "__main__":
    if len(sys.argv)==5 and sys.argv[1]=="read":
        require(sys.argv[3] in ("legacy","cut"), "invalid installed image")
        sys.stdout.buffer.write(encode(read(sys.argv[2],sys.argv[3],decode(Path(sys.argv[4]).read_bytes()),sys.stdin.buffer.read())))
    else:
        run()
