"""Check a native masked-root join against separately replayed VM endpoints and optional stock seals."""

import argparse
import json
from pathlib import Path
import subprocess
from native_scope_jobs import verify_split_bundle


def checked(command):
    return json.loads(subprocess.run(command, capture_output=True, check=True).stdout)


def rejected(command):
    if subprocess.run(command, capture_output=True).returncode == 0:
        raise AssertionError("accepted incorrect native scope evidence")


def run(args):
    role, number = args.frame.split("-")
    case = args.service.name
    folder = args.service / args.frame
    direct = args.direct / ("direct-"+case+"-"+role) / number
    recorded = args.original / (("boot-"+case+"-trace") if role == "source" else ("portable-dir-"+case)) / number
    steps = json.loads((recorded / "segments.json").read_bytes())
    original = json.loads((direct / "boundary.json").read_bytes())
    assert original["pre"] == steps[0]["pre"] and original["post"] == steps[-1]["post"]
    assert (direct / "journal").read_bytes() == (recorded / "journal").read_bytes()
    args.out.mkdir(parents=True, exist_ok=True)
    anchor = args.out / "anchor.json"
    anchor.write_text(json.dumps(dict(pre=original["pre"], post=original["post"],
                                      siblings=json.loads((direct / "siblings.json").read_bytes()))))
    totals = {}
    for mode in ("prepare", "singleton"):
        claims, proof = args.out / (mode+".claims.json"), args.out / (mode+".wire")
        counts = checked([args.quilt, mode, folder / "leaf-rows.jsonl", anchor, claims, proof])
        assert counts == checked([args.quilt, "verify", claims, proof])
        totals[mode] = counts
    claims = args.out / "prepare.claims.json"
    assert claims.read_bytes() == (args.out / "singleton.claims.json").read_bytes()
    pins = json.loads(claims.read_bytes())
    assert len(pins["segments"]) == len(steps)
    proof = args.out / "prepare.wire"
    bad_claim, bad_wire = args.out / "altered.json", args.out / "altered.wire"
    wrong = dict(pins, post=(bytes(32).hex()))
    bad_claim.write_text(json.dumps(wrong))
    rejected([args.quilt, "verify", bad_claim, proof])
    bad_wire.write_bytes(proof.read_bytes() + b"x")
    rejected([args.quilt, "verify", claims, bad_wire])
    if len(steps) > 1 and pins["segments"][0] != pins["segments"][-1]:
        bad_claim.write_text(json.dumps(dict(pins, segments=list(reversed(pins["segments"])))))
        rejected([args.quilt, "verify", bad_claim, proof])
    totals["sealed_segments"] = 0
    if args.receipts:
        # Claims are now independently checked by the native RV verifier and by the absolute-root attachment.
        details = []
        for i, ((before, after), info) in enumerate(zip(pins["segments"], steps, strict=True)):
            receipt = args.receipts.with_name(args.receipts.name+"-"+str(i)+".receipt")
            journal = "-" if info["exit"] == "split" else recorded / "journal"
            statement = checked([args.masked, "verify-roots", before, after, info["exit"], journal, receipt])
            assert (statement["masked_pre"], statement["masked_post"]) == (before, after)
            assert statement["output"] == info["output"]
            details.append(statement)
        totals["sealed_segments"] = len(details)
        totals["receipt_bytes"] = sum(args.receipts.with_name(args.receipts.name+"-"+str(i)+".receipt").stat().st_size
                                     for i in range(len(details)))
        totals["verified"] = details
    if args.bundle_receipt:
        verify_split_bundle(args.bundle_host, args.bundle_image, args.bundle_receipt, args.quilt,
                            claims, proof, bytes.fromhex(original["pre"]), bytes.fromhex(original["post"]),
                            (recorded / "journal").read_bytes())
        totals["resolved_claim_ledger_bytes"] = args.bundle_receipt.stat().st_size
    (args.out / "audit.json").write_text(json.dumps(totals, sort_keys=True)+"\n")
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("quilt","service","direct","original","out"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--frame", required=True)
    parser.add_argument("--masked", type=Path)
    parser.add_argument("--receipts", type=Path, help="prefix for ordered, genuine .receipt files")
    parser.add_argument("--bundle-receipt", type=Path, help="resolved proof of the ordered segment claims")
    parser.add_argument("--bundle-image", help="pinned hexadecimal image ID of the ledger verifier")
    parser.add_argument("--bundle-host", type=Path)
    options = parser.parse_args()
    assert options.masked is not None or options.receipts is None
    assert not options.bundle_receipt or options.bundle_image and options.bundle_host
    print(json.dumps(run(options),sort_keys=True))
