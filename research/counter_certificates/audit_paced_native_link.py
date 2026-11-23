"""Audit all original response identities, actual pacing milestones and matched complete-verification samples."""

import csv
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from check_paced_native_link import RATES, summarize
from native_link_inputs import ROOT
from packed_digit_runs import require


def audit(*, isolated=True):
    grouped, comparisons = {}, []
    counts = {}
    for phase in (("measured", "isolated") if isolated else ("measured",)):
        rates = list(RATES) if phase == "measured" else [250000]
        total = 0
        profiles = {}
        for n in ([464, 1024, 2048] if phase == "measured" else [1024, 2048]):
            manifest = json.loads((ROOT / "sources" / str(n) / "manifest.json").read_bytes())
            for name, spec in manifest.items():
                if phase == "isolated" and spec["cohort"] != "sparse":
                    continue
                area = ROOT / phase / str(n) / name
                rec = json.loads((area / "checked.json").read_bytes())
                methods = spec["arms"]
                trials = [json.loads(line) for line in (area / "observations.jsonl").read_text().splitlines()]
                keys = [(v["round"], v["rate"], v["method"]) for v in trials]
                target = {(j, r, m) for j in range(3) for r in rates for m in methods}
                require(len(keys) == len(target) and set(keys) == target, "missing, repeated or unplanned TCP observation")
                original = Path(spec["area"])
                require(sha256((original / "req").read_bytes()).hexdigest() == spec["request_sha256"]
                        and sha256((original / "expected").read_bytes()).hexdigest() == spec["expected_digest"],
                        "recorded official request or golden outputs changed")
                identities = {m: sha256(Path(path).read_bytes()).hexdigest() for m, (path, _) in methods.items()}
                for v in trials:
                    require(v["wire_sha256"] == identities[v["method"]] and v["bodies_sha256"] == spec["expected_bodies"]
                            and v["digest_sha256"] == spec["expected_digest"] and v["output_rows"] == spec["questions"]
                            and v["output_refs"] == spec["returned_refs"]
                            and v["receipt_checks"] == int(not v["method"].startswith("literal"))
                            and v["cpu"] == rec["cpu"] and (phase != "isolated" or v["cpu"] == 77),
                            "different receiver, custody, source or signed result")
                    if v["method"] != "index":
                        require(v["work"]["external_signed_size"] == 68732793 and v["work"]["source_rows"] == n,
                                "wrong external raw head or application prefix")
                    if v["rate"]:
                        require(v["last_ns"] - v["start_ns"] >= v["wire_bytes"] * 1000000000 // v["rate"],
                                "last payload arrived before its serialization budget")
                data = summarize(trials, methods, rates)
                require(rec["rates"] == data, "summary differs from raw monotonic milestones")
                profiles[f"{n}/{name}"] = data
                total += len(trials)
                for rate in rates:
                    rows = data[str(rate)]
                    fastest = min((rows[m]["ready_to_verified"], m) for m in methods if m.startswith("literal"))
                    winner = min((v["ready_to_verified"], m) for m, v in rows.items())
                    literal_floor = min(rows[m]["bytes"] for m in methods if m.startswith("literal")) / rate if rate else 0
                    for m, v in rows.items():
                        selected = [x for x in trials if x["method"] == m and x["rate"] == rate]
                        comparisons.append(dict(phase=phase, records=n, role=spec["role"], cohort=spec["cohort"],
                            distinct_returns=spec["returned_distinct"], asked=spec["questions"], rate_Bps=rate,
                            arm=m, arm_source=methods[m][1], bytes=v["bytes"], receipt_bytes=v["receipt_bytes"],
                            arrival_s=v["ready_to_last"], verified_s=v["ready_to_verified"],
                            min_verified_s=v["ready_to_verified_range"][0], max_verified_s=v["ready_to_verified_range"][1],
                            output_s=v["ready_to_rendered"], fastest_literal=fastest[1], best_literal_s=fastest[0],
                            best_median=winner[1], strict_margin_s=v.get("strict_margin_seconds", ""),
                            earliest_allowed_literal_last_s=literal_floor if rate else "",
                            strict_vs_sender_floor_s=(literal_floor - v["ready_to_verified_range"][1]
                                                      if rate and not m.startswith("literal") else ""),
                            send_quantums=median(x["sends"] for x in selected)))
        counts[phase] = total
        grouped[phase] = profiles
    output = dict(phase_counts=counts, endpoint="127.0.0.1 TCP", controlled_units="decimal payload bytes per second",
                  evidence=grouped)
    (ROOT / "audit.json").write_text(json.dumps(output, indent=2) + "\n")
    with (ROOT / "latency.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(comparisons[0]))
        writer.writeheader()
        writer.writerows(comparisons)
    print(json.dumps(counts))


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--matrix-only", action="store_true")
    audit(isolated=not ap.parse_args().matrix_only)
