"""Check original Go semantics, signed input provenance, and persistent comparison-only raw classes."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from memchr_wasm_guard import EXACT, ROOT, evaluate, profile


NEEDLES = (10, 32, 46, 47)


def run(n):
    s = obtain("go", n)
    raw = s.raw
    assert len(raw) == n and s.tree.at(n).root == s.sources["ordinary"][1].state.raw
    assert all(TreeHash.leaf(v) == s.tree.at(n).subroot(i, 1) for i, v in enumerate(raw))
    executable = ROOT / "check"
    labels, masks, counts = profile(executable, raw, NEEDLES)
    assert labels == list(map(set, s.labels))
    for row, marks in zip(raw, masks, strict=True):
        assert len(row) == len(marks) and all(m == EXACT or all(value != c for j, c in enumerate(NEEDLES)
                                                               if m >> j & 1) for value, m in zip(row, marks))
    secret = [bytes(b if m == EXACT else b ^ 127 for b, m in zip(row, tag)) for row, tag in zip(raw, masks)]
    frames = list(zip(secret, masks))
    assert evaluate(executable, frames, NEEDLES) == labels
    assert evaluate(executable, [(row, bytes([EXACT]) * len(row)) for row in raw], NEEDLES) == labels
    negatives = []
    if n == 144:
        for where, note in ((lambda m: 0 < m < EXACT, "missing authorized comparison"),
                            (lambda m: m == EXACT, "missing exact byte")):
            i, j = next((i, j) for i, row in enumerate(masks) for j, x in enumerate(row) if where(x))
            bad = list(frames)
            physical, marks = bad[i]
            changed = bytearray(marks)
            changed[j] = changed[j] & (changed[j] - 1)
            bad[i] = physical, bytes(changed)
            try:
                evaluate(executable, bad, NEEDLES)
            except ValueError:
                negatives.append(note)
            else:
                raise AssertionError("accepted " + note)
        strong_labels, strong_masks, _ = profile(executable, raw, NEEDLES, final_state=True)
        assert strong_labels == labels
        assert evaluate(executable, list(zip(raw, strong_masks)), NEEDLES, final_state=True) == strong_labels
        if strong_masks != masks:
            try:
                evaluate(executable, frames, NEEDLES, final_state=True)
            except ValueError:
                negatives.append("unknown persistent bytes when complete memory required")
            else:
                raise AssertionError("unchecked hidden complete final memory")
    else:
        strong_masks = []
    tally = Counter(x for marks in masks for x in marks)
    area = ROOT / str(n)
    area.mkdir(exist_ok=True, parents=True)
    (area / "classes.cbor").write_bytes(caps.encode(masks))
    report = dict(n=n, signed_size=s.sources["ordinary"][2], raw_bytes=sum(map(len, raw)), needles=NEEDLES,
                  classification_counts=tally, profile_counts={i: x for i, x in enumerate(counts) if x},
                  exposed=sum(row.count(EXACT) for row in masks),
                  final_state_exposed=sum(v.count(EXACT) for v in strong_masks) if strong_masks else None,
                  answer_sha256=sha256(caps.encode([sorted(row) for row in labels])).hexdigest(),
                  class_mask_sha256=sha256(caps.encode(masks)).hexdigest(), rejected=negatives)
    (area / "checked.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("size", choices=(144, 49152), type=int)
    run(p.parse_args().size)
