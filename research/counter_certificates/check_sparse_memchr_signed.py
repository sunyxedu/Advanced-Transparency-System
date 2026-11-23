"""Check sparse original Go execution and quantify actually skipped byte intervals, including full final memory."""

import argparse
import json

from check_shared_native_histories import obtain
import external_prefix_caps as caps
import memchr_wasm_guard as dense
from sparse_memchr_wasm_guard import ROOT, evaluate, frame_from_ranges, from_classes


NEEDLES = (10, 32)


def run(n):
    s = obtain("go", n)
    masks = caps.decode((dense.ROOT / str(n) / "classes.cbor").read_bytes())
    exe = ROOT / "check"
    frames = from_classes(s.raw, masks)
    compact = []
    for size, runs in frames:
        at, visible, private = 0, [], []
        for marker, value in runs:
            if marker == dense.EXACT:
                visible.append((at, value))
                at += len(value)
            else:
                private.append((at, value, marker))
                at += value
        compact.append(frame_from_ranges(size, visible, private))
    assert compact == frames
    labels, work = evaluate(exe, frames, NEEDLES, statistics=True)
    assert labels == list(map(set, s.labels)) == dense.evaluate(dense.ROOT / "check", list(zip(s.raw, masks)), NEEDLES)
    assert work["input_literal_bytes_copied"] == sum(m.count(dense.EXACT) for m in masks)
    assert work["input_hidden_bytes_not_copied"] == sum(map(len, s.raw)) - work["input_literal_bytes_copied"]
    strong_labels, strong_masks, _ = dense.profile(dense.ROOT / "check", s.raw, NEEDLES, final_state=True)
    endpoint, strong_work = evaluate(exe, from_classes(s.raw, strong_masks), NEEDLES, final_state=True, statistics=True)
    assert endpoint == strong_labels == labels
    rejected = []
    if strong_masks != masks:
        try:
            evaluate(exe, frames, NEEDLES, final_state=True)
        except ValueError:
            rejected.append("unavailable original byte at full final memory")
        else:
            raise AssertionError("accepted unresolved memory")
    if n == 144:
        i, j = next((i, j) for i, (_, groups) in enumerate(frames) for j, (mask, _) in enumerate(groups)
                    if mask not in (dense.EXACT, 0))
        bad = list(frames)
        size, groups = frames[i]
        edits = list(groups)
        marker, count = groups[j]
        edits[j] = marker & (marker - 1), count
        bad[i] = size, edits
        try:
            evaluate(exe, bad, NEEDLES)
        except ValueError:
            rejected.append("missing authenticated negative classification")
        else:
            raise AssertionError("unchecked byte comparison")
    out = ROOT / str(n)
    out.mkdir(exist_ok=True)
    (out / "final-classes.cbor").write_bytes(caps.encode(strong_masks))
    report = dict(rows=n, signed_size=s.sources["ordinary"][2], raw_bytes=sum(map(len, s.raw)),
                  sparse_work=work, full_state_work=strong_work, rejected=rejected)
    (out / "checked.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("size", type=int, choices=(144, 49152))
    run(p.parse_args().size)
