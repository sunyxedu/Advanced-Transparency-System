import json, glob, re, sys
root = sys.argv[1]; R = root + "/research/foldlog/results/"
rows = []
for f in sorted(glob.glob(R + "sec_n*.json")):
    t = open(f).read().strip()
    if t: rows.append(json.loads(t))
rows.sort(key=lambda d: (d["n"], d["k"]))
kb = lambda x: f"{x / 1000:,.0f}"
out = ["**可证明参数下的主表**（码率 1/8，q=121，三次扩域，每个进程 16 线程，多个配置同时运行所以计时偏慢）。这是唯一解码参数下的一组数字，是在加入钉值之前跑的（钉值不改变打开的个数）；q=67 那一档在同样这些配置上的数字见本表之后。", "",
       "| N | 每期更新 k | 本文审计，均值 / 最大 KB | 多路径合并后均值 KB（计算值） | Merkle 只增证明均值 KB | Merkle ÷ 本文 | 审计验证 ms，本文 / Merkle | 查询证明字节，本文 / Merkle 路径 | 每次更新 µs | 存储 字节/条 |",
       "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
for d in rows:
    a = d["merge_proof_mean_bytes"] + d["chain_audit_mean_bytes"]
    out.append("| %s | %s | %s / %s | %s | %s | %.2f | %.0f / %.0f | %s / %s | %.0f | %s |" % (f"{d['n']:,}", f"{d['k']:,}", kb(a), kb(d["transition_max_bytes"]), kb(d["audit_multiproof_mean_bytes"]), kb(d["baseline_audit_mean_bytes"]),
               d["baseline_audit_mean_bytes"] / a, d["audit_verify_ms_per_epoch"], d["baseline_audit_verify_ms"], f"{d['lookup_mean_bytes']:,}", d["baseline_lookup_bytes"], d["append_us_per_entry"], f"{d['persistent_bytes_per_entry']:,}"))
ok = all(d["transitions_ok"].split("/")[0] == d["transitions_ok"].split("/")[1] and d["lookups_ok"] == "400/400" for d in rows)
big = [d for d in rows if d["n"] == 1048576]
lo = min(big, key=lambda d: d["k"]); hi = max(big, key=lambda d: d["k"])
A = lambda d: d["merge_proof_mean_bytes"] + d["chain_audit_mean_bytes"]
out += ["", "全部转移和查询都通过验证（%s）。读法：" % ("是" if ok else "**否**"), "",
        "- 审计大小几乎不随 k 变化：N=2^20 时 k 从 %s 到 %s，本文从 %.2f MB 到 %.2f MB，Merkle 只增证明从 %.2f MB 到 %.2f MB。交叉点在每期约 1 万次更新，正是 WhatsApp 现在的量级；k=65,536 时本文小 %.1f 倍。" % (
            f"{lo['k']:,}", f"{hi['k']:,}", A(lo) / 1e6, A(hi) / 1e6, lo["baseline_audit_mean_bytes"] / 1e6, hi["baseline_audit_mean_bytes"] / 1e6, hi["baseline_audit_mean_bytes"] / A(hi)),
        "- 这里的 Merkle 对照是 N=2^20 的树。真实系统的树更深（WhatsApp 约 36.5 层），实际 AKD 证明是每期 12–37 MB，所以相对实际部署的差距比表里的大。",
        "- 查询证明 4–8 KB，是同规模 Merkle 路径的 7–11 倍。",
        "- “多路径合并后”一列是把同一棵树上的认证路径去重后的大小，按公式算出，没有实现对应的验证器。"]
# ---- the same configurations on the final protocol at q = 67 (table pins, pins of single-use commitments, layer pins, suffix audits)
rows67 = {}
# the layout of section 3.8 (merged commitments, shared query positions) if that sweep has been run, else the one before it
new_layout = bool(glob.glob(R + "secg_n*.json"))
for f in sorted(glob.glob(R + ("secg_n*.json" if new_layout else "secf_n*.json"))):
    t = open(f).read().strip()
    if t: d = json.loads(t.splitlines()[-1]); rows67[(d["n"], d["k"])] = d
pairs = [(d, rows67[(d["n"], d["k"])]) for d in rows if (d["n"], d["k"]) in rows67]
if pairs:
    assert all(j["q"] == 67 and j["transitions_ok"].split("/")[0] == j["transitions_ok"].split("/")[1] and j["lookups_ok"] == "400/400" for _, j in pairs), "a q = 67 sweep run failed"
    out += ["", ("**同样的配置，q=67（3.7 节的三种钉值、后缀审计，加 3.8 节的合并承诺与共用查询位置）。** `run_sweep_g.sh`；每个进程 16 线程，运行时机器上同时有别的任务，计时只供参考。" if new_layout else "**同样的配置，q=67（3.7 节的最终协议：三种钉值，后缀审计）。** `run_sweep_q67.sh`；每个进程 16 线程，单独运行。"), "",
            "| N | 每期更新 k | 审计均值 KB：q=121 → q=67 | 多路径编码后：q=121 → q=67 | Merkle 只增证明 ÷ 本文（q=67） | 审计验证 ms：q=121 → q=67 | 查询证明字节 | 每次更新 µs：q=121 → q=67 |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for u, j in pairs:
        out.append("| %s | %s | %s → %s | %s → %s | %.2f | %.0f → %.0f | %s | %.0f → %.0f |" % (f"{u['n']:,}", f"{u['k']:,}", kb(A(u)), kb(A(j)), kb(u["audit_multiproof_mean_bytes"]), kb(j["audit_multiproof_mean_bytes"]),
                   j["baseline_audit_mean_bytes"] / A(j), u["audit_verify_ms_per_epoch"], j["audit_verify_ms_per_epoch"], f"{j['lookup_mean_bytes']:,}", u["append_us_per_entry"], j["append_us_per_entry"]))
    ratio = sum(A(j) / A(u) for u, j in pairs) / len(pairs)
    cross = [(u["k"], j["baseline_audit_mean_bytes"] / A(j)) for u, j in pairs if u["n"] == 1048576]
    out += ["", ("左边 q=121 的数字是加入钉值和 3.8 节的改动之前测的，所以下面的比例是三样东西合起来的效果：查询数从 121 降到 67、合并承诺、共用查询位置。" if new_layout else "") + "q=67 时审计证明平均是 q=121 时的 %.0f%%，全部转移和查询通过验证。N=2^20 时，对同规模的理想化 Merkle 只增证明的交叉点从每期约 1 万次更新移到约 %s 次（表中 Merkle ÷ 本文 第一次超过 1 的那一档）。计时两组不可直接比较：q=121 那组是多个配置同时跑的。" % (
        100 * ratio, f"{min((k for k, r in cross if r >= 1), default=0):,}")]
text = "\n".join(out)
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--SEC-->\n" + text + "\n<!--/SEC-->"
if "<!--/SEC-->" in s: s = re.sub(r"<!--SEC-->.*?<!--/SEC-->", lambda m: block, s, flags=re.S)
else:
    anchor = "<!--TABLE-->"; assert anchor in s
    s = s.replace(anchor, block + "\n\n下面是早先在 q=34 下测的表。按 3.5 节，**q=34 不是安全参数**；这些数字只用于看证明大小和时间如何随 N、k、q 变化。\n\n" + anchor, 1)
open(p, "w").write(s); print(text)
