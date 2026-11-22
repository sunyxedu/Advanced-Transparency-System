"""Independent original-root RV witnesses, with either composable partial maps or one flat page union."""

from dataclasses import asdict
from io import BytesIO
import json
from struct import Struct, pack
import subprocess

from packed_digit_runs import require
from scoped_page_contract import Suite, Work
from scoped_vm_service import Frame, Ports, original_parts
from vindex_history import digest


SEGMENT = Struct("<QIIQI")
PAGE_BYTES = 1024
PAGES = 1 << 22
FLAT, SCOPED = b"RVflat01", b"RVtree01"


def take(stream, n):
    data = stream.read(n)
    require(len(data) == n, "truncated RV witness")
    return data


def number(stream, size=4):
    return int.from_bytes(take(stream, size), "big")


def field(data):
    return pack(">I", len(data)) + data


def read_field(stream, limit):
    n = number(stream)
    require(n <= limit, "oversized RV witness field")
    return take(stream, n)


def unpack_scope(raw):
    stream = BytesIO(raw)
    require(take(stream, 8) == b"RVscop01", "wrong native scope codec")
    meta = take(stream, SEGMENT.size)
    count = int.from_bytes(take(stream, 8), "little")
    require(0 < count <= PAGES, "invalid scoped page count")
    entries = []
    for _ in range(count):
        index = int.from_bytes(take(stream, 4), "little")
        require((not entries or entries[-1][0] < index) and index < PAGES
                and int.from_bytes(take(stream, 8), "little") == PAGE_BYTES, "invalid scoped input page")
        entries.append((index, take(stream, PAGE_BYTES)))
    data = take(stream, int.from_bytes(take(stream, 8), "little"))
    require(not stream.read(1), "unused scoped input")
    return meta, entries, data


def flat_input(meta, current, data):
    result = bytearray(b"RVscop01" + meta + pack("<Q", len(current)))
    for index, value in current.items():
        result.extend(pack("<IQ", index, PAGE_BYTES))
        result.extend(value)
    return bytes(result) + pack("<Q", len(data)) + data


def scope_domain(profile, po2):
    from hashlib import sha256
    return Suite(sha256(b"RVpages1" + profile.root + profile.proof_image + profile.abi + bytes([po2])).digest())


def rows_from(info, profile, po2):
    require(info["profile"] == profile.abi.hex() and info["image"] == profile.proof_image.hex()
            and info["po2"] == po2 and info["pages"] == len(info["rows"]), "different scoped verifier or segment")
    result = [(i, bytes.fromhex(a), bytes.fromhex(b)) for i, a, b in info["rows"]]
    require(result and all(type(i) is int and 0 <= i < PAGES and digest(a) and digest(b) for i,a,b in result)
            and all(x[0] < y[0] for x,y in zip(result,result[1:])), "bad native page rows")
    return result


def join_order(count):
    """Binary carry matches chronological, streaming reconstruction by a reader."""
    for i in range(1, count + 1):
        yield False
        for _ in range((i & -i).bit_length() - 1):
            yield True
    for _ in range(count.bit_count() - 1):
        yield True


def merge(stack, op):
    right = stack.pop()
    stack[-1] = op(stack[-1], right)


def emit_rows(stream, entries):
    stream.write(pack(">I", len(entries)))
    for index, before, after in entries:
        changed = before != after
        stream.write(pack(">IB", index, changed) + before)
        if changed:
            stream.write(after)


def read_rows(stream):
    length = number(stream)
    require(0 < length <= PAGES, "bad joined footprint")
    result = []
    for _ in range(length):
        index, changed, before = number(stream), number(stream, 1), take(stream, 32)
        after = take(stream, 32) if changed else before
        require(changed <= 1 and (not changed or before != after) and index < PAGES
                and (not result or result[-1][0] < index), "bad joined page disclosure")
        result.append((index, before, after))
    return result


def attach(host, pre, post, rows, siblings):
    request = {"pre": pre.hex(), "post": post.hex(), "siblings": [d.hex() for d in siblings],
               "rows": [(i, a.hex(), b.hex()) for i, a, b in rows]}
    result = subprocess.run([host, "scope-anchor"], input=json.dumps(request).encode() + b"\n",
                            capture_output=True)
    require(result.returncode == 0, "different original native memory root")
    checked = json.loads(result.stdout)
    require(checked["pre"] == request["pre"] and checked["post"] == request["post"], "different native anchor")
    return {k: int(checked[k]) for k in ("pages", "siblings", "changed_pages", "old_forks", "changed_forks")}


def build_files(folder, out, profile, po2, host, replay):
    out.mkdir(parents=True, exist_ok=True)
    sources = original_parts(folder)
    generated = []
    parts = out / "parts"
    parts.mkdir(exist_ok=True)
    for i, path in enumerate(sources):
        scoped = parts / f"{i}.scope"
        subprocess.run([host, "scope-pack", path, scoped], check=True)
        generated.append(scoped)
    anchor = subprocess.run([host, "scope-anchor-build"],input=json.dumps([str(p) for p in sources]).encode(),
                            capture_output=True, check=True)
    siblings = [bytes.fromhex(v) for v in json.loads(anchor.stdout)]
    records = json.loads((folder / "segments.json").read_bytes())
    journal = (folder / "journal").read_bytes()
    post = bytes.fromhex(records[-1]["post"])
    common = pack(">I", len(sources)) + post + field(journal) + pack(">I", len(siblings)) + b"".join(siblings)
    initial, stack = {}, []
    contract = scope_domain(profile, po2)
    (out / "scope-domain").write_text(contract.scope.hex() + "\n")
    with (out / "scoped.rv").open("wb") as packet, (out / "leaf-rows.jsonl").open("w") as observations:
        def link(a, b):
            parent, evidence = contract.stitch(a, b)
            packet.write(field(evidence))
            return parent

        packet.write(SCOPED + common)
        it = iter(generated)
        for is_join in join_order(len(sources)):
            if is_join:
                merge(stack, link)
            else:
                raw = next(it).read_bytes()
                info = replay(raw)
                rows = rows_from(info, profile, po2)
                observations.write(json.dumps(info["rows"], separators=(",", ":")) + "\n")
                stack.append(contract.build(rows))
                packet.write(field(raw))
                for index, page in unpack_scope(raw)[1]:
                    initial.setdefault(index, page)
        emit_rows(packet, contract.entries(stack[0]))
    with (out / "flat.rv").open("wb") as packet:
        packet.write(FLAT + common + pack(">I", len(initial)))
        for index, data in sorted(initial.items()):
            packet.write(pack(">I", index) + data)
        for path in generated:
            meta, _, data = unpack_scope(path.read_bytes())
            packet.write(meta + field(data))


def check_frame(path, expected_format, profile, po2, pre, expected_exit, host, replay):
    ports = Ports()
    with path.open("rb") as packet:
        require(take(packet, 8) == expected_format, "wrong computation evidence kind")
        count, post, journal = number(packet), take(packet,32), read_field(packet, 1024)
        require(0 < count <= path.stat().st_size // 4, "invalid source interval length")
        n = number(packet)
        require(n <= PAGES, "invalid native frontier length")
        siblings = [take(packet, 32) for _ in range(n)]
        if expected_format == SCOPED:
            rows, costs = read_tree(packet, count, ports, profile, po2, replay)
        else:
            rows, costs = read_flat(packet, count, ports, profile, po2, replay)
        require(not packet.read(1), "unused evidence after original VM exit")
    proof = attach(host, pre, post, rows, siblings)
    return Frame(ports.finish(pre, post, expected_exit, journal), journal,
                 dict(ports.counts(), wire_bytes=path.stat().st_size, anchor=proof, **costs))


def read_tree(packet, count, ports, profile, po2, replay):
    contract = scope_domain(profile, po2)
    construction, validation, closure = Work(), Work(), Work()
    stack = []
    proof_bytes = leaf_bytes = 0

    def link(left, right):
        nonlocal proof_bytes
        proof = read_field(packet, 8 + 164*(left.count+right.count))
        proof_bytes += 4 + len(proof)
        return contract.verify(left, right, proof, work=validation)

    for is_join in join_order(count):
        if is_join:
            merge(stack, link)
        else:
            raw = read_field(packet, (1 << po2) * (PAGE_BYTES + 2048))
            info = replay(raw)
            rows = rows_from(info, profile, po2)
            ports.advance(info)
            leaf_bytes += 4 + len(raw)
            stack.append(contract.build(rows, work=construction).summary)
    start = packet.tell()
    entries = read_rows(packet)
    require(contract.build(entries, work=closure).summary == stack[0], "detached union differs from verified leaves")
    return entries, dict(original_leaf_bytes=leaf_bytes, join_witness_bytes=proof_bytes,
                         union_disclosure_bytes=packet.tell()-start, leaf_work=asdict(construction),
                         join_work=asdict(validation), disclosure_work=asdict(closure))


def read_flat(packet, count, ports, profile, po2, replay):
    number_of_pages = number(packet)
    require(0 < number_of_pages <= PAGES, "impossible flat page count")
    current = {}
    previous = -1
    for _ in range(number_of_pages):
        index = number(packet)
        require(previous < index < PAGES, "unsorted flat memory supply")
        current[index] = take(packet, PAGE_BYTES)
        previous = index
    values = {}
    for _ in range(count):
        meta, data = take(packet, SEGMENT.size), read_field(packet, (1 << po2)*(PAGE_BYTES+2048))
        info = replay(flat_input(meta, current, data))
        ports.advance(info)
        rows = rows_from(info, profile, po2)
        changed = set()
        for i, a, b in rows:
            require(i in current and (i not in values or values[i][1] == a), "flat memory failed to carry")
            first = values[i][0] if i in values else a
            values[i] = (first, b)
            if a != b:
                changed.add(i)
        writes = info["writes"]
        require([i for i, _ in writes] == sorted(changed), "flat execution omitted a changed page")
        for i, value in writes:
            page = bytes.fromhex(value)
            require(len(page) == PAGE_BYTES, "incorrect post-page size")
            current[i] = page
    require(len(values) == len(current), "unused flat memory page")
    return [(i, *values[i]) for i in current], dict(union_input_bytes=number_of_pages*(4+PAGE_BYTES)+4,
                                                    local_sdk_import_pages=count*number_of_pages)


def persistent_flat(path, profile, po2, pre, expected_exit, host):
    """Replay from one retained memory image; supply the trusted old root directly to the native verifier."""
    from hashlib import sha256
    require(sha256(profile.path.read_bytes()).digest() == profile.abi, "changed trusted flat verifier profile")
    ports = Ports()
    with path.open("rb") as packet:
        require(take(packet, 8) == FLAT, "wrong flat role codec")
        count, post, journal = number(packet), take(packet, 32), read_field(packet, 1024)
        siblings = number(packet)
        require(0 < count <= path.stat().st_size // 4 and siblings <= PAGES, "invalid flat frame bounds")
        packet.seek(32*siblings, 1)
        page_count = number(packet)
        require(0 < page_count <= PAGES, "invalid flat footprint")
        packet.seek(0)
        with subprocess.Popen([host, "scope-flat", profile.path, str(po2), pre.hex()], stdin=packet,
                              stdout=subprocess.PIPE) as proc:
            def response():
                row = proc.stdout.readline()
                require(row, "native flat verifier rejected the frame")
                return json.loads(row)
            for _ in range(count):
                info = response()
                require(info["profile"] == profile.abi.hex() and info["image"] == profile.proof_image.hex()
                        and info["po2"] == po2, "different flat machine")
                ports.advance(info)
            final = response()
            require(not proc.stdout.read(1) and proc.wait() == 0 and final["segments"] == count
                    and bytes.fromhex(final["post"]) == post and bytes.fromhex(final["journal"]) == journal,
                    "incorrect flat result")
    anchor = final["anchor"]
    require(anchor["pages"] == page_count and anchor["siblings"] == siblings
            and anchor["pre"] == pre.hex() and anchor["post"] == post.hex(),
            "flat anchor differs from the supplied union")
    costs = dict(ports.counts(), wire_bytes=path.stat().st_size, anchor=anchor,
                 union_input_bytes=4+page_count*(4+PAGE_BYTES), local_sdk_import_pages=page_count)
    return Frame(ports.finish(pre, post, expected_exit, journal), journal, costs)
