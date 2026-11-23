"""Prepare disclosure-equivalent, genuine cold source packets for the loopback timing matrix."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack

from build_raw_row_projection import ID, PAGE_ID, ROOT as ROWS
from check_original_gap_cold_cost import OUT as COMPUTE, source_area
from check_extended_source_queries import native
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport, transport
from native_crossover_reader import carriage
from native_reorder_tape import natural, take
from packed_digit_runs import require
import raw_row_pages
import raw_row_projection as rows
import row_projection_transport as columns
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions


ROOT = Path("tmp/native-loopback-2026-11-23")


def separated(values, signal, dates, width, transpose):
    sizes = bytes().join(varint(len(v)) for v in values)
    if transpose:
        first = bytes(v[j] for j in range(width) for v in values if j < len(v))
    else:
        first = b"".join(v[:width] for v in values)
    return [b"NLrawC01", signal, dates, width, transpose, sizes, first, b"".join(v[width:] for v in values)]


def read_raw(obj, dates):
    if obj[0] == b"RGfull01":
        _, signature, calendar, layout, tape = obj
        require(calendar == dates, "different original literal chronology")
        return signature, genesis.records(tape, layout, dates[-1])
    require(len(obj) == 8 and obj[0] == b"NLrawC01", "wrong literal source")
    _, signature, calendar, width, transpose, sizes, first, tail = obj
    require(calendar == dates and type(width) is int and 1 <= width <= 1024 and type(transpose) is bool
            and all(type(v) is bytes for v in (sizes, first, tail)), "incorrect raw column framing")
    h = BytesIO(sizes)
    ns = [natural(h) for _ in range(dates[-1])]
    require(not h.read(1) and all(n <= (4 << 20) - 12 for n in ns) and sum(ns) < 1 << 29
            and len(first) == sum(min(n, width) for n in ns) and len(first) + len(tail) == sum(ns),
            "incorrect signed record lengths")
    if transpose:
        fronts = [bytearray(min(n, width)) for n in ns]
        at = 0
        for j in range(width):
            for part in fronts:
                if j < len(part):
                    part[j] = first[at]
                    at += 1
    else:
        r = BytesIO(first)
        fronts = [take(r, min(n, width)) for n in ns]
    t = BytesIO(tail)
    return signature, [bytes(part) + take(t, n - len(part)) for part, n in zip(fronts, ns, strict=True)]


def _file(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes(data)
    return path


def raw_choices(values, signal, dates, original):
    supplied = original.read_bytes()
    choices = [(len(supplied), "prior-best-raw", supplied)]
    # Separate fixed ordinal columns without parsing or changing a single original byte.
    for width, transpose in [(16, False), (64, False), (16, True), (64, True)]:
        obj = separated(values, signal, dates, width, transpose)
        if read_raw(obj, dates)[1] != values:
            raise ValueError("raw source separator changed input")
        wire, codec_name = best_transport(obj)
        choices.append((len(wire), f"first-{width}/{'transposed' if transpose else 'split'}/{codec_name}", wire))
    return min(choices)


def hybrid(rows_in, qs, dates, signal, positions, entries, table, pages):
    prefix = ROWS / "sabre1024"
    old = rows.build_delivery(entries, rows_in, table, len(rows_in), positions, dates, qs, signal,
                              (prefix / "pages.receipt").read_bytes(), reuse_outputs=0)
    old[0] = b"RRpgLog1"
    old[4] = pages.prefix(1024)
    packet, coding = columns.best(old, qs)
    alternatives = [(len(packet), "certified-1024-and-literal-tail/" + coding, packet)]
    single_source = ROWS / "sabre464"
    claim = (single_source / "dense.verified").read_bytes()
    require(claim[:12] == b"RRvalid1" + pack(">I", 1), "different old residual certificate")
    eligible = [i for i, e in enumerate(entries) if i not in positions and any(e[1]) and rows.fact(*e) == claim[12:]]
    if eligible:
        index = eligible[0]
        directory = rows.Directory(TreeHash, True)
        directory.append_leaf(claim[12:])
        clean = [(len(v), rows.bitmap(len(v), ()), TreeHash.leaf(v), v) for v in rows_in]
        clean[index] = entries[index]
        for borrow in (False, True):
            if borrow:
                for i in positions:
                    clean[i] = entries[i]
            obj = rows.build_delivery(clean, rows_in, directory, len(rows_in), positions, dates, qs, signal,
                                      (single_source / "dense.receipt").read_bytes(), reuse_outputs=2)
            wire, method = columns.best(obj, qs)
            alternatives.append((len(wire), f"genuine-single-residual/{int(borrow)}/" + method, wire))
    return min(alternatives), [(v, why) for v, why, _ in alternatives]


def prepare(n):
    base = source_area("sabre", n)
    out = ROOT / "sources" / str(n)
    first = "ordinary-464-few" if n == 464 else "ordinary-sparse"
    dates = caps.decode((base / first / "dates").read_bytes())
    literal = base / first / "raw-control"
    signal, values = read_raw(transport(literal.read_bytes()), dates)
    raw_size, raw_name, raw_wire = raw_choices(values, signal, dates, literal)
    strong_raw = _file(out / "literal", raw_wire)
    index_source = obtain("sabre", 464) if n == 464 else None
    if n == 2048:
        old = source_area("sabre", 1024)
        schedule = caps.decode((old / "schedule").read_bytes()) + [[] for _ in range(1024)]
        entries, _, _, table, _ = rows.prepare(values, schedule)
        pages = raw_row_pages.Pages(values[:1024], entries[:1024], [j for j in dates if j <= 1024])
        require(pages.journal == (ROWS / "sabre1024/pages.verified").read_bytes(), "earlier page source changed")
    manifest = {}
    for role in ("ordinary", "grouped"):
        for cohort in (("few", "all") if n == 464 else ("sparse", "popular")):
            name = f"{role}-{n}-{cohort}" if n == 464 else f"{role}-{cohort}"
            area = base / name
            case_dir = out / name
            question = (area / "req").read_bytes()
            qs = read_questions(codec.decode(question))
            received = caps.decode((COMPUTE / f"sabre{n}/cold" / name / "ground-truth-bodies").read_bytes())
            positions = {i for i, v in received[0]}
            require(all(values[i] == v for i, v in received[0]) and len(qs) == len(received[1])
                    and (area / "raw-control").read_bytes() == literal.read_bytes(), "unmatched original data or requests")
            truth = caps.encode([sha256(caps.encode(tuple((i, values[i]) for i in ps))).digest() for ps in received[1]])
            require(truth == (area / "expected").read_bytes(), "incorrect independent original output reference")
            arms = {"literal": [str(strong_raw), raw_name]}
            if raw_size < literal.stat().st_size:
                arms["literal-old"] = [str(literal), "prior-best-raw"]
            row_folder = ROWS / f"sabre{n}/paged" / name
            extras = {}
            if n != 2048:
                require((row_folder / "req").read_bytes() == question and (row_folder / "expected").read_bytes() == truth,
                        "different issued row comparator questions")
                source = min([p for p in (row_folder / "pages-cold", row_folder / "shared-single-cold") if p.exists()],
                             key=lambda p: p.stat().st_size)
                gap = min((area / "wire", row_folder / "matched-gap-cold"), key=lambda p: p.stat().st_size)
                arms["row"] = [str(source), source.name]
                arms["gap"] = [str(gap), "original-gap/" + gap.name]
            else:
                gap_wire, method = columns.best(transport((area / "wire").read_bytes()), qs)
                arms["gap"] = [str(_file(case_dir / "gap", gap_wire)), "original-gap/" + method]
                (length, why, row_wire), extras["whole_row_options"] = hybrid(values, qs, dates, signal, positions,
                                                                               entries, table, pages)
                arms["row"] = [str(_file(case_dir / "row", row_wire)), why]
            if index_source is not None:
                obj = native(index_source, role, qs)
                standard, brotli, _ = carriage(obj)
                selected = min(standard, brotli, key=len)
                arms["index"] = [str(_file(case_dir / "index", selected)), "genuine-terminal-" + role]
            manifest[name] = dict(role=role, cohort=cohort, arms=arms, area=str(area), questions=len(qs),
                                  returned_distinct=len(positions), returned_refs=sum(map(len, received[1])),
                                  expected_digest=sha256(truth).hexdigest(),
                                  expected_bodies=sha256(caps.encode(received)).hexdigest(),
                                  request_sha256=sha256(question).hexdigest(), calendar=dates, **extras)
    _file(out / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
    print(n, {k: [(a, Path(p[0]).stat().st_size) for a, p in v["arms"].items()] for k, v in manifest.items()}, flush=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("n", type=int, choices=(464, 1024, 2048))
    prepare(parser.parse_args().n)
