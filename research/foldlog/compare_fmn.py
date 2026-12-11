"""Comparison against the Forget-me-not Trees artifact (ePrint 2026/1276), using the authors' own CSV files.

usage: python3 compare_fmn.py FMN_DIR [TRACE_JSON]
FMN_DIR holds copies of data/feb_1_2026.csv, results/kt_compare_feb_verify.csv, results/ef_size_sweep.csv,
results/latest_virtual_m27.csv, results/monitoring.csv from https://github.com/gkaptch1/ForgetMeNotTrees.
Nothing from that repository is built or run here; only its published numbers are read.
"""
import csv, glob, json, os, statistics as st, sys
from math import log2

def rows(path): return list(csv.DictReader(open(path)))
def fmn_bits(n, m=2 ** 27):          # Elias-Fano size of a k=2 Bloom filter of n labels, per label
    return 2 * (log2(m / (2 * n)) + 2)
def fmn_bytes(n, m=2 ** 27):         # compressed filter of one batch; a raw bitmap (m bits) is the cap
    return min(m, n * fmn_bits(n, m)) / 8 if 2 * n < m else m / 8

def main(fdir, trace=None):
    here = os.path.dirname(os.path.abspath(__file__)); out = {}
    # 1. check the size model against the authors' sweep
    sweep = {}
    for r in rows(fdir + "/ef_size_sweep.csv"): sweep.setdefault((int(r["m"]), int(r["n"])), []).append(float(r["bits_per_n"]))
    err = max(abs(st.mean(v) - fmn_bits(n, 2 ** m)) for (m, n), v in sweep.items())
    out["fmn_model_max_abs_error_bits_per_update"] = round(err, 2)
    # 2. per-epoch audit on the same WhatsApp epochs
    cmp_ = rows(fdir + "/kt_compare_feb_verify.csv")
    day = dict(epochs=len(cmp_), updates=sum(int(r["total_keys"]) for r in cmp_), akd_gb=sum(float(r["whatsapp_proof_kb"]) for r in cmp_) / 1e6, fmn_mb=sum(float(r["our_proof_kb"]) for r in cmp_) / 1e3,
               akd_median_mb=st.median(float(r["whatsapp_proof_kb"]) for r in cmp_) / 1e3, fmn_median_kb=st.median(float(r["our_proof_kb"]) for r in cmp_),
               fmn_verify_ms_median=st.median(float(r["verify_ms"]) for r in cmp_), updates_per_epoch_median=st.median(int(r["total_keys"]) for r in cmp_))
    out["whatsapp_day"] = {k: (round(v, 2) if isinstance(v, float) else v) for k, v in day.items()}
    if trace and os.path.exists(trace) and os.path.getsize(trace) > 0:
        t = json.loads(open(trace).read()); ser = t["series"]; n = len(ser); sub = cmp_[:n]
        assert all(int(a["total_keys"]) == b[0] for a, b in zip(sub, ser)), "trace epochs do not line up with the CSV"
        mine = [b[1] for b in ser]; multi = [b[2] for b in ser]
        out["same_epochs"] = dict(epochs=n, updates=sum(b[0] for b in ser), transitions_ok=t["transitions_ok"],
            akd_kb=dict(median=round(st.median(float(r["whatsapp_proof_kb"]) for r in sub)), total_mb=round(sum(float(r["whatsapp_proof_kb"]) for r in sub) / 1e3)),
            fmn_kb=dict(median=round(st.median(float(r["our_proof_kb"]) for r in sub), 1), min=min(float(r["our_proof_kb"]) for r in sub), max=max(float(r["our_proof_kb"]) for r in sub), total_mb=round(sum(float(r["our_proof_kb"]) for r in sub) / 1e3, 1)),
            ours_kb=dict(median=round(st.median(mine) / 1e3), min=round(min(mine) / 1e3), max=round(max(mine) / 1e3), total_mb=round(sum(mine) / 1e6, 1), multiproof_median=round(st.median(multi) / 1e3)),
            verify_ms=dict(fmn_median=round(st.median(float(r["verify_ms"]) for r in sub), 2), ours_median=round(st.median(b[5] for b in ser), 1)),
            ours_append_s_per_epoch_median=round(st.median(b[4] for b in ser), 2), ours_append_s_per_epoch_max=round(max(b[4] for b in ser), 1), threads=t["threads"],
            ours_lookup_bytes=t["lookup_mean_bytes"], ours_persistent_bytes_per_entry=t["persistent_bytes_per_entry"],
            ours_catchups=[dict(epochs=c["epochs_skipped"], updates=c["updates_skipped"], spans=c["spans"], ours_mb=round(c["catchup_bytes"] / 1e6, 1), ours_per_epoch_mb=round(c["per_epoch_audit_bytes"] / 1e6, 1),
                                fmn_mb=round(sum(float(r["our_proof_kb"]) for r in sub[c["from"]:c["to"]]) / 1e3, 1), akd_mb=round(sum(float(r["whatsapp_proof_kb"]) for r in sub[c["from"]:c["to"]]) / 1e3)) for c in t["catchups"]])
    # 3. bytes per audited interval as a function of the number of updates in it
    sec = []
    for f in sorted(glob.glob(here + "/results/sec_n*.json")):
        s = open(f).read().strip()
        if s:
            d = json.loads(s); sec.append((d["k"], d["n"], d["merge_proof_mean_bytes"] + d["chain_audit_mean_bytes"], d["baseline_audit_mean_bytes"]))
    ours_flat = st.median(a for _, _, a, _ in sec) if sec else None
    table = []
    for n in [1000, 10000, 100000, 1000000, 2000000, 4000000, 10000000, 30000000]:
        near = min(sec, key=lambda x: abs(log2(x[0]) - log2(n))) if sec else None
        table.append(dict(updates=n, fmn_kb_m27=round(fmn_bytes(n) / 1e3, 1), fmn_kb_m30=round(fmn_bytes(n, 2 ** 30) / 1e3, 1), akd_kb=round(n * 2.03, 0),
                          ours_measured_kb=(round(near[2] / 1e3) if near and abs(log2(near[0]) - log2(n)) < 0.7 else None), ours_measured_at=(dict(k=near[0], n=near[1]) if near and abs(log2(near[0]) - log2(n)) < 0.7 else None)))
    out["per_interval"] = table
    if sec:
        big = max(sec, key=lambda x: x[0]); ours_big = big[2]          # audit measured at the largest batch size
        def cross(m):
            lo, hi = 1000, 10 ** 8
            while hi - lo > 1000:
                mid = (lo + hi) // 2
                lo, hi = (mid, hi) if fmn_bytes(mid, m) < ours_big else (lo, mid)
            return lo
        out["crossover_updates_per_interval_vs_fmn_m27"] = cross(2 ** 27); out["crossover_updates_per_interval_vs_fmn_m30"] = cross(2 ** 30)
        out["ours_audit_kb_at_largest_k"] = round(ours_big / 1e3); out["largest_k"] = big[0]; out["ours_median_audit_kb_at_q121"] = round(ours_flat / 1e3)
    # 4. lookups (latest value) and monitoring in Forget-me-not
    lat = rows(fdir + "/latest_virtual_m27.csv"); b = {}
    for r in lat:
        ls = int(r["leaves_since"]); key = "<1e7" if ls < 1e7 else "1e7-1e8" if ls < 1e8 else "1e8-1e9" if ls < 1e9 else "1e9-1e10" if ls < 1e10 else ">=1e10"
        b.setdefault(key, []).append(int(r["proof_bytes"]))
    out["fmn_latest_value_proof_kb_by_leaves_since"] = {k: dict(n=len(v), median=round(st.median(v) / 1e3, 1), max=round(max(v) / 1e3, 1)) for k, v in b.items()}
    out["fmn_membership_part_kb_median"] = round(st.median(int(r["membership_bytes"]) for r in lat) / 1e3, 1)
    mon = rows(fdir + "/monitoring.csv"); bm = {}
    for r in mon: bm.setdefault(int(r["n_leaves"]), []).append(int(r["proof_bytes"]))
    ks = sorted(bm); out["fmn_monitoring_kb_median"] = {str(k): round(st.median(bm[k]) / 1e3, 1) for k in (ks[0], ks[len(ks) // 2], ks[-1])}
    print(json.dumps(out, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
