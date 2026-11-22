"""Verify shared original-manifest windows against authenticated original corpora and the saved independent answers."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_shared_issuance_cover import reject
from check_shared_window_service import open128
from check_signed_projection import load
import external_prefix_caps as caps
import manifest_window_control as control
import shared_manifest_source as original
import shared_window_codec as codec


def run(name, temporary):
    archive = open128(name,temporary=temporary)
    frames = original.from_binary_job(archive.trust,(archive.graph/"ordinary/binary.input").read_bytes())
    receipt = temporary/"recursive-source-2026-11-20"/("source-"+name)/str(len(frames))/"source.receipt"
    source = original.authenticate(archive.trust,receipt,archive.host)
    context = caps.encode([receipt.read_bytes(),archive.signature])
    golden = load(archive.graph,"answers")
    report = {}
    for kind, requests in archive.requests.items():
        views = dict(enumerate(archive.views[kind]))
        check = lambda q, packet: control.verify(kind,source,archive.signature,q,packet,archive.notes)
        def packet(q):
            return control.produce(kind,q,frames,archive.raw,archive.labels,archive.tree,archive.sources[kind],views)
        for indices in ([0], [len(requests)//2,len(requests)-1]):
            q = [requests[i] for i in indices]
            evidence = packet(q)
            assert [sha256(caps.encode(v)).digest() for v in check(q,evidence)] == [golden[i] for i in indices]
            bad = evidence.copy()
            bad[3] += b"x"
            reject(lambda:check(q,bad))
            bad = evidence.copy()
            bad[2] = [*bad[2],[source.size,bytes(32)]]
            reject(lambda:check(q,bad))
            altered = [list(v) for v in q]
            altered[0][7] = bytes(32)
            reject(lambda:check(altered,evidence))
            altered = [list(v) for v in q]
            altered[0][2] = bytes(32)
            reject(lambda:check(altered,evidence))
        evidence=packet(requests)
        wire, sizes=codec.encode(evidence)
        answers=check(requests,codec.decode(wire))
        assert [sha256(caps.encode(v)).digest() for v in answers] == golden
        bad = list(evidence)
        bad[1] = [x.copy() for x in evidence[1]]
        bad[1][0][1] += b"x"
        reject(lambda:check(requests,bad))
        report[kind]=dict(context=len(context), context_sha256=sha256(context).hexdigest(), transport=len(wire),
            transport_choices=sizes, packet_sha256=sha256(wire).hexdigest(), total=len(context)+len(wire),
            projection_bytes=len(evidence[3]), bodies=len(evidence[1]),body_bytes=sum(len(v) for _,v in evidence[1]),
            extra_hashes=len(evidence[2]),shared_pin_bytes=len(caps.encode(evidence[4])),
            queries=len(requests),actual_outputs=sum(map(len,answers)),signed_size=archive.sources[kind][2])
    return report


if __name__ == "__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=("sabre","go"))
    cli.add_argument("--temporary",type=Path,default=Path("tmp"))
    args=cli.parse_args()
    print(json.dumps(run(args.case,args.temporary),sort_keys=True))
