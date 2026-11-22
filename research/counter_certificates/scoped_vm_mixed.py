"""Original application semantics with guarded host-free user splits and strictly checked I/O elsewhere."""

from contextlib import contextmanager, nullcontext
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from packed_digit_runs import require
from scoped_vm_absolute import Frontier, write_sidecar
from scoped_vm_seals import verified
from scoped_vm_service import Frame, Ports, original_parts
import scoped_vm_wire as wire


def safe(info):
    counts = info.get("schedule_scratch")
    require(type(counts) is list and len(counts) == 4 and all(type(v) is int and v >= 0 for v in counts)
            and counts[0] == counts[1] == counts[3] == 0, "program observes mutable segmentation scratch")
    return info


@contextmanager
def masked_roots(host):
    with subprocess.Popen([host,"roots"],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        def roots(rows):
            data = json.dumps([(i,a.hex(),b.hex()) for i,a,b in rows], separators=(",",":"))
            proc.stdin.write(data.encode()+b"\n")
            proc.stdin.flush()
            raw = proc.stdout.readline()
            require(raw,"native masked root computation rejected")
            result = json.loads(raw)
            require(result["pages"] == len(rows), "wrong native masked page count")
            return result["masked_pre"], result["masked_post"]
        try:
            yield roots
        finally:
            proc.stdin.close()
        require(proc.wait() == 0, "native masked computation failed")


def build(out, original, first, length, pure_prefix, quilt, fixed, host):
    old = original_parts(original)
    records = json.loads((original/"segments.json").read_bytes())
    total = len(old)
    require(0 <= first < first+length < total and len(records) == total, "select a contiguous interior user run")
    journal = (original/"journal").read_bytes()
    post = bytes.fromhex(records[-1]["post"])
    header = pack(">III", total,first,length) + post + wire.field(journal)
    format_tag = b"RVuserF1" if fixed else b"RVuserM1"
    filename = "mixed-fixed.rv" if fixed else "mixed-masked.rv"
    with (out/filename).open("wb") as target:
        target.write(format_tag+header)
        for i in range(first):
            target.write(wire.field((out/"parts"/f"{i}.scope").read_bytes()))
        if fixed:
            target.write(bytes.fromhex(records[first]["pre"]) + bytes.fromhex(records[first+length-1]["post"]))
            target.write(wire.field((fixed/"boundary.bin").read_bytes()))
        for i in range(first, first+length):
            _, _, private = wire.unpack_scope((out/"parts"/f"{i}.scope").read_bytes())
            require(not private and records[i]["before"] == records[i]["after"] and records[i]["exit"] == "split",
                    "producer supplied an interval with guest I/O")
            if fixed:
                receipt = fixed / f"{i-first}.receipt"
            else:
                stem = pure_prefix.with_name(pure_prefix.name+f"-{i}")
                public = json.loads(stem.with_suffix(".user.json").read_bytes())
                target.write(bytes.fromhex(public["masked_pre"])+bytes.fromhex(public["masked_post"]))
                target.write(wire.field(stem.with_suffix(".guard").read_bytes()))
                receipt = stem.with_suffix(".receipt")
            target.write(wire.field(receipt.read_bytes()))
        for i in range(first+length, total):
            target.write(wire.field((out/"parts"/f"{i}.scope").read_bytes()))
        if fixed:
            boundaries = []
            for lo,hi in ((0,first),(first+length,total)):
                if lo < hi:
                    answer = subprocess.run([host,"scope-anchor-build"],input=json.dumps([str(p) for p in old[lo:hi]]).encode(),
                                            capture_output=True,check=True)
                    boundaries.append((bytes.fromhex(records[lo]["pre"]),[bytes.fromhex(x) for x in json.loads(answer.stdout)]))
            side = out/"mixed-fallback.refs"
            write_sidecar(side,boundaries)
            target.write(wire.field(side.read_bytes()))
        else:
            target.write(wire.field(quilt.read_bytes()))


def check(path, profile, po2, pre, expected_exit, replay, host, mask_host, quilt_host, *, fixed=False):
    ports, pairs, decoded_claims = Ports(), [], []
    fallback_bytes = receipts_bytes = raw_seals = guard_bytes = 0
    observations = [0]*4
    sides = []
    with TemporaryDirectory() as tmp, path.open("rb") as stream:
        dst = Path(tmp)
        require(wire.take(stream,8) == (b"RVuserF1" if fixed else b"RVuserM1"), "unknown guarded source codec")
        total, first, length = (wire.number(stream) for _ in range(3))
        require(0 <= first < first+length < total and total <= path.stat().st_size//4, "bad guarded source interval")
        post, journal = wire.take(stream,32), wire.read_field(stream,1024)
        with (nullcontext(None) if fixed else masked_roots(mask_host)) as roots:
            def fallback(lo,hi):
                nonlocal fallback_bytes
                memory = {}
                for i in range(lo,hi):
                    part = wire.read_field(stream,(1<<po2)*(wire.PAGE_BYTES+2048))
                    info = safe(replay(part))
                    ports.advance(info)
                    require((info["exit"] != "split") == (i+1 == total), "incorrect original application boundary")
                    rows = wire.rows_from(info, profile, po2)
                    fallback_bytes += 4+len(part)
                    for j, amount in enumerate(info["schedule_scratch"]):
                        observations[j] += amount
                    if fixed:
                        for p,a,b in rows:
                            require(p not in memory or memory[p][1] == a, "incompatible fallback segment")
                            memory[p] = (memory[p][0] if p in memory else a,b)
                    else:
                        pairs.append(roots(rows))
                if fixed and lo < hi:
                    sides.append([(p,*memory[p]) for p in sorted(memory)])

            fallback(0,first)
            if fixed:
                run_pre, run_post = wire.take(stream,32), wire.take(stream,32)
                boundary = wire.read_field(stream,path.stat().st_size)
                (dst/"boundary").write_bytes(boundary)
                guard_bytes = 4+len(boundary)
            receipts = []
            for i in range(first,first+length):
                require(ports.exit in (None,"split"), "user split after original termination")
                if not fixed:
                    start, end = wire.take(stream,32).hex(), wire.take(stream,32).hex()
                    guard = wire.read_field(stream,path.stat().st_size)
                    (dst/"guard").write_bytes(guard)
                    guard_bytes += 4+len(guard)
                proof = wire.read_field(stream,path.stat().st_size)
                file = dst / f"{i}.receipt"
                file.write_bytes(proof)
                receipts.append(file)
                receipts_bytes += len(proof)
                if not fixed:
                    native = verified([mask_host,"verify-user",start,end,dst/"guard",file])
                    require(native["masked_pre"] == start and native["masked_post"] == end
                            and native["exit"] == "SystemSplit" and native["public_input"] == bytes(32).hex()
                            and native["output"] is None and native["dispatch_guard"]["resume_mode"] == 0
                            and native["native_domain_po2"] <= po2,
                            "SDK seal did not prove the protected interior user split")
                    pairs.append([start,end])
                    decoded_claims.append(native)
                    raw_seals += native["native_seal_bytes"]
                # The verified user-mode dispatch exclusion prevents any event in this host-port tape.
                ports.exit, ports.output = "split", None
                ports.segments += 1
            if fixed:
                native = verified([mask_host,"fixed-verify",run_pre.hex(),run_post.hex(),dst/"boundary",*receipts])
                require(native["segments"] == length and native["original_pre"] == run_pre.hex()
                        and native["original_post"] == run_post.hex() and len(native["native_domain_po2s"]) == length
                        and all(type(h) is int and 0 <= h <= po2 for h in native["native_domain_po2s"]),
                        "different fixed-dispatch computation or unsupported native proof domain")
                decoded_claims.append(native)
                raw_seals = native["native_seal_bytes"]
            fallback(first+length,total)
        side = wire.read_field(stream,path.stat().st_size)
        require(not stream.read(1) and ports.segments == total, "unused guarded frame material")
        if fixed:
            endpoints = [(pre,run_pre)] if first else []
            if not first:
                require(run_pre == pre, "different entering full frame")
            endpoints.append((run_post,post))
            require(len(sides) == len(endpoints), "missing fallback run")
            (dst/"outside").write_bytes(side)
            anchors = []
            with (dst/"outside").open("rb") as native_stream:
                frontier = Frontier(native_stream,len(sides))
                for (start,end), rows in zip(endpoints,sides,strict=True):
                    old, siblings = frontier.next()
                    require(start == old, "different original fallback boundary")
                    anchors.append(wire.attach(host,start,end,rows,siblings))
                frontier.finish()
        else:
            (dst/"claims").write_text(json.dumps({"pre":pre.hex(),"post":post.hex(),"segments":pairs},separators=(",",":")))
            (dst/"side").write_bytes(side)
            anchors = verified([quilt_host,"verify",dst/"claims",dst/"side"])
    costs = dict(segments=total, replayed_segments=total-length, guarded_user_splits=length, wire_bytes=path.stat().st_size,
                 replayed_guest_cycles=ports.cycles, replayed_paging=ports.paging, replayed_page_visits=ports.pages,
                 scratch_checked_segments=ports.segments-length,
                 unconditional_native_gas_bound=None, fallback_scope_fields=fallback_bytes, receipt_files=receipts_bytes,
                 native_seal_bytes=raw_seals, dispatch_guard_fields=guard_bytes, final_attachment=len(side),
                 scratch=observations, anchors=anchors, native_claims=decoded_claims)
    return Frame(ports.finish(pre,post,expected_exit,journal),journal,costs)


def changed_evidence(path, fixed):
    data = path.read_bytes()
    from io import BytesIO
    stream = BytesIO(data)
    wire.take(stream,8)
    _, first, length = (wire.number(stream) for _ in range(3))
    wire.take(stream,32)
    wire.read_field(stream,1024)
    for _ in range(first):
        wire.read_field(stream,len(data))
    require(length >= 2, "need two real leaves to check receipt ordering")
    if fixed:
        wire.take(stream,64)
        guard_len = wire.number(stream)
        guard = stream.tell()
        wire.take(stream,guard_len)
    bounds = []
    for j in range(length):
        if not fixed:
            wire.take(stream,64)
            size = wire.number(stream)
            if j == 0:
                guard, guard_len = stream.tell(), size
            wire.take(stream,size)
        start = stream.tell()
        wire.read_field(stream,len(data))
        bounds.append((start, stream.tell()))
    require(guard_len and bounds[0][1] <= bounds[1][0],"incorrect protected test evidence")
    (a,b),(c,d) = bounds[:2]
    return (("changed-guard", data[:guard] + bytes([data[guard]^1]) + data[guard+1:]),
            ("wrong-proof-order", data[:a] + data[c:d] + data[b:c] + data[a:b] + data[d:]),
            ("wrong-app-image", data[:20] + bytes(32) + data[52:]),
            ("extra-semantic-input", data + b"x"))
