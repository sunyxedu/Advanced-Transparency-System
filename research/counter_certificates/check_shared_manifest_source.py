"""Compare client-reconstructed checkpoint catalogues with the two independently proven native histories."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import binary_historical_control as binary
from check_shared_issuance_cover import reject
from check_signed_projection import load
from detached_graph_read import Trust
import registered_rows as groups
import shared_manifest_source as original


def check(base, raw, host, sumdb):
    reports = {}
    for name, epochs in (("sabre", 4), ("go", 3)):
        d = base / (name + "128")
        trust = Trust(*load(d, "trust"))
        signed = load(d, "signed-head")
        frames = original.from_binary_job(trust, (d / "ordinary/binary.input").read_bytes())
        wire = original.encode(frames)
        path = raw / ("source-" + name) / str(epochs) / "source.receipt"
        source = original.authenticate(trust, path, host)
        projection = original.disclose(source, signed, wire, sumdb)
        bi = binary.verify_source(trust, (base / "final-binary_issuances.id").read_text().strip(),
                                  [d / "final-control/ordinary.receipt"], host, signed, sumdb)
        bg = groups.verify_source(trust, (base / "final-registered_rows.id").read_text().strip(),
                                  [d / "group-joint" / f"0-{epochs}.receipt"], host, signed, sumdb,
                                  grouped=True, joint_births=True)
        assert projection.binary[1:] == bi[1:] and projection.grouped[1:] == bg[1:]
        assert projection.binary_views == tuple(binary.at(bi, *v) for v in load(d / "ordinary", "views"))
        assert projection.grouped_views == tuple(groups.at(bg, *v) for v in load(d / "group-joint", "views"))
        assert projection.manifests == frames and len(frames) == source.epochs == epochs
        reject(lambda: original.disclose(source, signed, wire[:-1], sumdb))
        reject(lambda: original.disclose(source, signed, wire + b"x", sumdb))
        for i in range(0,len(wire),61):
            corrupt = wire[:i] + bytes([wire[i]^1]) + wire[i+1:]
            reject(lambda: original.disclose(source, signed, corrupt, sumdb))
        reject(lambda: original.disclose(source, signed, original.encode(reversed(frames)), sumdb))
        groups_by_frame = [len(m.rows) for m in frames]
        blocks = sum(len(m.roots) for m in frames)
        singletons = sum(ref.count == 1 for m in frames for _, ref in m.rows)
        g = sum(groups_by_frame)
        assert len(wire) == 8+8*epochs+32*blocks+73*singletons+89*(g-singletons)
        reports[name] = dict(source_image=trust.raw_image.hex(), pinned_policy=trust.policy.hex(),
            source_receipt_bytes=path.stat().st_size, receipt_sha256=sha256(path.read_bytes()).hexdigest(),
            certified_prefix=source.size,signed_size=bi[2],actual_issued_sizes=[v.size for v in projection.binary_views],
            frames=epochs,groups=g,groups_per_frame=groups_by_frame,singletons=singletons,
            distinct_keys=len(projection.by_key),aligned_raw_roots=blocks,wire_bytes=len(wire),
            disclosure_sha256=sha256(wire).hexdigest(), native_binary_catalogue=bi[1].history.hex(),
            native_group_catalogue=bg[1].history.hex(), checked_native_views=2*(epochs+1))
    return reports


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    for name in ("archives","raw_receipts","receipt_host","sumdb"):
        cli.add_argument(name,type=Path)
    a = cli.parse_args()
    print(json.dumps(check(a.archives,a.raw_receipts,a.receipt_host,a.sumdb),sort_keys=True))
