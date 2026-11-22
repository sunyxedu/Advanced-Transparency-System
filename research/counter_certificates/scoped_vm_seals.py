"""Bind genuine SDK segment seals to freshly checked application semantics and the issued native boundary."""

import json
import os
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

import external_vm_prefix as vm
from packed_digit_runs import require
from scoped_vm_service import Frame, Ports
import scoped_vm_wire as wire
from vindex_history import digest


def build(out, journal, quilt, prefix):
    with (out / "scoped.rv").open("rb") as old:
        require(wire.take(old, 8) == wire.SCOPED, "expected published application witness")
        count = wire.number(old)
        post = wire.take(old, 32)
        require(journal == wire.read_field(old, 1024), "different published journal")
    with (out / "sealed.rv").open("wb") as target:
        target.write(b"RVseal01" + pack(">I",count) + post + wire.field(journal))
        for i in range(count):
            target.write(wire.field((out/"parts"/f"{i}.scope").read_bytes()))
            receipt = prefix.with_name(prefix.name + f"-{i}.receipt")
            target.write(wire.field(receipt.read_bytes()))
        target.write(wire.field(quilt.read_bytes()))


def verified(command):
    response = subprocess.run(command, capture_output=True, env=dict(os.environ, RISC0_DEV_MODE="0"))
    require(response.returncode == 0, "stock SDK seal or joint masked opening rejected")
    return json.loads(response.stdout)


def read(path, profile, po2, pre, expected_exit, replay, mask_host, quilt_host):
    """No precomputed .rows, claimed mask roots, host ports, or original per-segment absolute roots are inputs."""
    ports = Ports()
    details, pairs = [], []
    scope_bytes = file_bytes = seal_bytes = 0
    with TemporaryDirectory() as tmp, path.open("rb") as packet:
        folder = Path(tmp)
        require(wire.take(packet, 8) == b"RVseal01", "wrong strict sealed source encoding")
        count, post, journal = wire.number(packet), wire.take(packet,32), wire.read_field(packet,1024)
        require(0 < count <= path.stat().st_size // 8, "invalid sealed group count")
        (folder / "journal").write_bytes(journal)
        for i in range(count):
            scoped = wire.read_field(packet, (1 << po2)*(wire.PAGE_BYTES+2048))
            certificate = wire.read_field(packet, path.stat().st_size)
            scope_bytes += 4 + len(scoped)
            file_bytes += len(certificate)
            info = replay(scoped)
            rows = wire.rows_from(info, profile, po2)
            ports.advance(info)
            last = i+1 == count
            stop = expected_exit if last else "split"
            require(info["exit"] == stop and (not last or info["output"] == vm.output_digest(journal).hex()),
                    "different app termination in strict scoped replay")
            # Rows and expected exit are obtained exclusively from this verifier's execution.
            (folder / "rows").write_text(json.dumps([(p,a.hex(),b.hex()) for p,a,b in rows], separators=(",",":")))
            (folder / "receipt").write_bytes(certificate)
            claim = verified([mask_host, "verify", folder/"rows", stop, folder/"journal" if last else "-", folder/"receipt"])
            names = {"split": "SystemSplit", "pause": "Paused(0)", "halt": "Halted(0)"}
            require(claim["exit"] == names[stop] and claim["public_input"] == bytes(32).hex()
                    and claim["output"] == info["output"] and claim["pages"] == len(rows),
                    "masked SDK claim differs from checked source")
            old, new = claim["masked_pre"], claim["masked_post"]
            require(digest(bytes.fromhex(old)) and digest(bytes.fromhex(new)), "invalid masked SDK roots")
            pairs.append([old,new])
            seal_bytes += claim["native_seal_bytes"]
            details.append(dict(masked_pre=old, masked_post=new, native_seal_bytes=claim["native_seal_bytes"],
                                receipt_file_bytes=len(certificate), exit=stop, shutdown_cycle=claim["shutdown_cycle"],
                                public_input=claim["public_input"], journal_commitment=claim["output"],
                                replayed_cycles=info["cycles"], paging=info["paging"],
                                original_port_before=info["before"], original_port_after=info["after"]))
        proof = wire.read_field(packet,path.stat().st_size)
        require(not packet.read(1), "trailing sealed evidence")
        claims = {"pre": pre.hex(), "post": post.hex(), "segments": pairs}
        (folder / "claims").write_text(json.dumps(claims, separators=(",",":")))
        (folder / "quilt").write_bytes(proof)
        quilt = verified([quilt_host,"verify",folder/"claims",folder/"quilt"])
    costs = dict(ports.counts(), wire_bytes=path.stat().st_size, strict_scope_payload_fields=scope_bytes,
                 authenticated_native_seals=seal_bytes, receipt_files=file_bytes, native_quilt_bytes=len(proof),
                 quilt=quilt, sdk_claims=details)
    return Frame(ports.finish(pre, post, expected_exit, journal),journal,costs)


def rejected_variants(path, profile, po2, pre, expected_exit, replay, mask_host, quilt_host):
    with path.open("rb") as source:
        require(wire.take(source,8) == b"RVseal01", "missing original strict frame")
        n, post, journal = wire.number(source), wire.take(source,32), wire.read_field(source,1024)
        parts = [(wire.read_field(source,path.stat().st_size),wire.read_field(source,path.stat().st_size)) for _ in range(n)]
        quilt = wire.read_field(source,path.stat().st_size)
        require(n >= 2 and quilt and journal and not source.read(1), "expected two sealed source segments")

    def encode(values, result, opening):
        return (b"RVseal01" + pack(">I",n) + post + wire.field(result) +
                b"".join(wire.field(raw) + wire.field(receipt) for raw,receipt in values) + wire.field(opening))

    swapped = list(parts)
    swapped[0], swapped[1] = (parts[0][0],parts[1][1]), (parts[1][0],parts[0][1])
    empty = [(parts[0][0], b""), *parts[1:]]
    cases = (("wrong-stock-seal", encode(swapped,journal,quilt)), ("missing-stock-seal", encode(empty,journal,quilt)),
             ("different-journal", encode(parts,bytes([journal[0]^1])+journal[1:],quilt)),
             ("incomplete-native-attachment", encode(parts,journal,quilt[:-1])))
    failures = []
    with TemporaryDirectory() as tmp:
        changed = Path(tmp) / "packet"
        for label, packet in cases:
            changed.write_bytes(packet)
            try:
                read(changed, profile, po2, pre, expected_exit, replay, mask_host, quilt_host)
            except ValueError:
                failures.append(label)
            else:
                raise AssertionError("accepted incorrect strict proof: " + label)
    return failures
