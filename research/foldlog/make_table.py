"""Markdown tables from results/*.json (one JSON object per file)."""
import json, glob
rows = []
for f in sorted(glob.glob("results/par_*.json") + glob.glob("results/cubic_*.json") + glob.glob("results/thr*.json")):
    t = open(f).read().strip()
    if t:
        d = json.loads(t); d["file"] = f.split("/")[-1]; d["thr"] = "/thr" in f; d["threads"] = int(f.split("thr")[1].split("_")[0]) if "/thr" in f else 1; rows.append(d)
def kb(x): return "%.0f" % (x / 1000)
main = [d for d in rows if not d["thr"] and d["a"] == 3]
main.sort(key=lambda d: (d["q"], d.get("ext_degree", 2), d["n"], d["k"]))
print("| N | k | q | 扩域次数 | 本文审计，均值 / 最大 KB | 多路径合并后均值 KB | Merkle 只增证明，均值 KB | Merkle ÷ 本文 | 审计验证 ms，本文 / Merkle |")
print("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for d in main:
    ours = d["merge_proof_mean_bytes"] + d["chain_audit_mean_bytes"]
    print("| %s | %s | %d | %d | %s / %s | %s | %s | %.2f | %.1f / %.1f |" % (f"{d['n']:,}", f"{d['k']:,}", d["q"], d.get("ext_degree", 2), kb(ours), kb(d["transition_max_bytes"]),
          kb(d["audit_multiproof_mean_bytes"]) if d.get("audit_multiproof_mean_bytes") else "—", kb(d["baseline_audit_mean_bytes"]), d["baseline_audit_mean_bytes"] / ours, d["audit_verify_ms_per_epoch"], d["baseline_audit_verify_ms"]))
print()
print("| N | k | 查询证明字节，本文 / Merkle 路径 | 查询哈希数 | 服务器出证 µs | 验证 µs | 每次更新 ms（单线程） | 持久存储 字节/条 |")
print("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for d in [d for d in main if d["q"] == 34 and d.get("ext_degree", 2) == 2]:
    print("| %s | %s | %s / %s | %d | %.1f | %.0f | %.2f | %s |" % (f"{d['n']:,}", f"{d['k']:,}", f"{d['lookup_mean_bytes']:,}", d["baseline_lookup_bytes"], d["lookup_mean_hashes"], d["lookup_server_us"], d["lookup_verify_us"], d["append_us_per_entry"] / 1000, f"{d['persistent_bytes_per_entry']:,}"))
thr = [d for d in rows if d["thr"]]
if thr:
    print()
    print("| N | k | q | 线程 | 每期追加 s | 每秒更新数 | 审计均值 KB | 转移与查询全部通过 |")
    print("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for d in sorted(thr, key=lambda d: (d["n"], d["q"], d["threads"])):
        print("| %s | %s | %d | %d | %.2f | %s | %s | %s，%s |" % (f"{d['n']:,}", f"{d['k']:,}", d["q"], d["threads"], d["append_s_per_epoch"], f"{1e6 / d['append_us_per_entry']:,.0f}", kb(d["merge_proof_mean_bytes"] + d["chain_audit_mean_bytes"]), d["transitions_ok"], d["lookups_ok"]))
