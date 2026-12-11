import json, re, sys, os
root = sys.argv[1]; R = root + "/research/foldlog/results/"
c = json.load(open(R + "compare_fmn.json"))
se = c.get("same_epochs"); day = c["whatsapp_day"]; pi = c["per_interval"]
L = []
L.append("**真实负载重放：WhatsApp 的逐期更新量。** Forget-me-not 的作者公开了他们从 WhatsApp 审计日志里取的两天数据（每期的新增密钥数、更新密钥数、AKD 证明大小）和他们自己逐期的证明大小。下面用其中 2026-02-01 那天的数据。那一天共 %s 期、%s 次密钥操作，每期中位数 %s 次；AKD 的证明合计 %.1f GB（中位数 %.1f MB），Forget-me-not 合计 %.1f MB（中位数 %.1f KB，验证中位数 %.1f ms）。Forget-me-not 的代码没有在这里构建或运行，只读了它发布的结果文件。" % (
    f"{day['epochs']:,}", f"{day['updates']:,}", f"{int(day['updates_per_epoch_median']):,}", day["akd_gb"], day["akd_median_mb"], day["fmn_mb"], day["fmn_median_kb"], day["fmn_verify_ms_median"]))
L.append("")
if se:
    L.append("原型从空字典开始，重放这一天的前 %d 期（共 %s 次操作，每期的操作数取自日志，标签是合成的互不相同的串），码率 1/8、q=121、%d 线程。全部 %s 次转移通过验证。同样这 %d 期上三者的每期审计证明：" % (se["epochs"], f"{se['updates']:,}", se["threads"], se["transitions_ok"], se["epochs"]))
    L.append("")
    L.append("| | 每期中位数 | 最小 / 最大 | 这 %d 期合计 | 每期验证时间中位数 |" % se["epochs"])
    L.append("| --- | ---: | ---: | ---: | ---: |")
    L.append("| AKD（WhatsApp 实际日志） | %.1f MB | — | %.1f GB | 未测 |" % (se["akd_kb"]["median"] / 1e3, se["akd_kb"]["total_mb"] / 1e3))
    L.append("| Forget-me-not（作者的结果文件） | %.1f KB | %.1f / %.1f KB | %.1f MB | %.2f ms |" % (se["fmn_kb"]["median"], se["fmn_kb"]["min"], se["fmn_kb"]["max"], se["fmn_kb"]["total_mb"], se["verify_ms"]["fmn_median"]))
    L.append("| 本文（实测） | %.2f MB | %.2f / %.2f MB | %.1f MB | %.0f ms |" % (se["ours_kb"]["median"] / 1e3, se["ours_kb"]["min"] / 1e3, se["ours_kb"]["max"] / 1e3, se["ours_kb"]["total_mb"], se["verify_ms"]["ours_median"]))
    L.append("")
    r_f = se["ours_kb"]["median"] / se["fmn_kb"]["median"]; r_a = se["akd_kb"]["median"] / se["ours_kb"]["median"]
    L.append("- 每期审计：本文比 AKD 的实际证明小约 %.0f 倍，比 Forget-me-not **大约 %.0f 倍**。" % (r_a, r_f))
    L.append("- 口径差别：AKD 和 Forget-me-not 的数字对应 WhatsApp 的真实规模（树里约 10^11 个节点）；本文的字典在这次重放结束时只有 %s 条。本文的证明大小随规模按 log² 增长，到那个规模还会更大；按层数估计约 1.5–2 倍，没有实测。" % f"{se['updates']:,}")
    L.append("- 本文其他量（同一次运行）：查询证明 %.1f KB；持久存储每条 %s 字节；服务器每期出证中位数 %.1f 秒、最长 %.0f 秒（%d 线程），最长的那几期是在重写最大的一层，超过了 30 秒的期长，实际部署需要把大合并摊到多期里做，原型没有。" % (
        se["ours_lookup_bytes"] / 1e3, f"{se['ours_persistent_bytes_per_entry']:,}", se["ours_append_s_per_epoch_median"], se["ours_append_s_per_epoch_max"], se["threads"]))
    tr = json.loads(open(R + "trace_feb2026_216epochs_q121.json").read()); import collections, statistics as st
    by = collections.defaultdict(list)
    for kk, ab, mb, base, aps, vms, tg in tr["series"]: by[tg].append((ab, aps))
    parts = "；".join("%d 期合并到第 %d 层（审计中位数 %.1f MB，出证中位数 %.0f 秒）" % (len(by[tg]), tg, st.median(x[0] for x in by[tg]) / 1e6, st.median(x[1] for x in by[tg])) for tg in sorted(by))
    tot = sum(x[4] for x in tr["series"])
    L.append("- 按合并的目标层分：%s。出证总时间 %.0f 秒，平均每期 %.1f 秒，其中 %.0f%% 花在最上面那几次大合并上。" % (parts, tot, tot / len(tr["series"]), 100 * sum(x[4] for x in tr["series"] if x[4] > 30) / tot))
    cu = se["ours_catchups"]
    if cu:
        L.append("- 跨期追赶（3.6 节）在同一段日志上：")
        L.append("")
        L.append("  | 跳过的期数 | 其间的操作数 | 本文追赶下载量 | 本文逐期审计合计 | Forget-me-not 逐期合计 | AKD 逐期合计 |")
        L.append("  | ---: | ---: | ---: | ---: | ---: | ---: |")
        for x in cu:
            L.append("  | %d | %s | %.1f MB | %.1f MB | %.1f MB | %.1f GB |" % (x["epochs"], f"{x['updates']:,}", x["ours_mb"], x["ours_per_epoch_mb"], x["fmn_mb"], x["akd_mb"] / 1e3))
        L.append("")
        L.append("  在这段不到两小时的日志上，Forget-me-not 逐期合计仍比本文的追赶量小；它每期约 38 KB，本文每个跳跃证明约 2 MB，所以要离线约 %d 期以上（按 2⌈log₂E⌉ 个跳跃证明的上界估计）本文才更小。" % (next(E for E in range(100, 100000, 50) if 2 * (E).bit_length() * 2.1e3 < 38.2 * E)))
else:
    L.append("（重放运行没有完成，此处没有本文的实测数字。）")
L.append("")
L.append("**每个审计间隔的字节数与间隔内更新数的关系。** Forget-me-not 的审计证明基本就是本期更新所成过滤器的压缩表示。用它的参数（m=2^27，k=2）和 Elias–Fano 编码，每次更新是 2·(log₂(m/2n)+2) 比特，n 是间隔内的更新数；这个公式与作者扫描文件里的全部数据点最多相差 %.2f 比特。间隔内更新越多，每次更新的比特数越少，但总量仍近似线性，直到过滤器接近饱和（m 比特，16.8 MB）。本文的审计证明不含 n 的线性项。" % c["fmn_model_max_abs_error_bits_per_update"])
L.append("")
L.append("| 间隔内更新数 | AKD（按实际日志每次更新约 2.0 KB） | Forget-me-not，m=2^27 | Forget-me-not，m=2^30 | 本文（实测，q=121） |")
L.append("| ---: | ---: | ---: | ---: | ---: |")
def fmt(kb): return ("%.1f KB" % kb) if kb < 1000 else ("%.2f MB" % (kb / 1e3)) if kb < 1e6 else ("%.1f GB" % (kb / 1e6))
big = None
p = R + "sec_n4194304_k1048576.json"
if os.path.exists(p) and os.path.getsize(p) > 0:
    d = json.loads(open(p).read()); big = (d["merge_proof_mean_bytes"] + d["chain_audit_mean_bytes"]) / 1e3
for r in pi:
    ours = fmt(r["ours_measured_kb"]) + "（k=%s）" % f"{r['ours_measured_at']['k']:,}" if r["ours_measured_kb"] else ("%s（k=1,048,576）" % fmt(big) if (big and r["updates"] == 1000000) else "未测")
    L.append("| %s | %s | %s | %s | %s |" % (f"{r['updates']:,}", fmt(r["akd_kb"]), fmt(r["fmn_kb_m27"]), fmt(r["fmn_kb_m30"]), ours))
L.append("")
L.append("按本文在每期 %s 次更新时实测的 %.2f MB，与 Forget-me-not 的交叉点在每个审计间隔约 %.1f 百万次更新（m=2^27）或约 %.1f 百万次（m=2^30），相当于 WhatsApp 现在约 %d–%d 分钟的更新量。间隔更短时 Forget-me-not 的证明更小，间隔更长时本文更小。表中 Forget-me-not 在 10^5 以上的数字是按上面的公式算的，不是它的实测；本文在 2×10^6 及以上没有实测（内存不够），只能说证明里没有随 n 线性增长的项。" % (
    f"{c['largest_k']:,}", c["ours_audit_kb_at_largest_k"] / 1e3, c["crossover_updates_per_interval_vs_fmn_m27"] / 1e6, c["crossover_updates_per_interval_vs_fmn_m30"] / 1e6,
    round(c["crossover_updates_per_interval_vs_fmn_m30"] / (day["updates"] / day["epochs"] * 2)), round(c["crossover_updates_per_interval_vs_fmn_m27"] / (day["updates"] / day["epochs"] * 2))))
L.append("")
fl = c["fmn_latest_value_proof_kb_by_leaves_since"]; mon = c["fmn_monitoring_kb_median"]
order = ["<1e7", "1e7-1e8", "1e8-1e9", "1e9-1e10", ">=1e10"]
L.append("**查询与监控。** Forget-me-not 结果文件里“查某标签最新值”的证明大小，按该条目之后新增的叶子数分组（中位数 / 最大）：" + "；".join("%s：%.0f / %.0f KB" % (k.replace("<1e7", "少于 10^7").replace("1e7-1e8", "10^7–10^8").replace("1e8-1e9", "10^8–10^9").replace("1e9-1e10", "10^9–10^10").replace(">=1e10", "10^10 以上"), fl[k]["median"], fl[k]["max"]) for k in order if k in fl) +
         "。其中成员证明部分的中位数是 %.0f KB。本文一次查询（一条折叠路径）实测 4.9–8.0 KB（N 从 6.5 万到 420 万），按公式在 5×10^8 条时约 13–16 KB，不随之后的更新增长；重度更新的用户要多探测几组（见下）。监控：Forget-me-not 的中位数从 %s 个叶子（约 6 小时）的 %.1f KB 到 %s 个叶子（约一个月）的 %.1f KB；本文是一次查询，与间隔无关。两者在一个月以内相当。" % (
    c["fmn_membership_part_kb_median"], *[x for k in (sorted(mon, key=int)[0], sorted(mon, key=int)[-1]) for x in (f"{int(k):,}", mon[k])]))
text = "\n".join(L)
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--TRACE-->\n" + text + "\n<!--/TRACE-->\n\n"
if "<!--/TRACE-->" in s: s = re.sub(r"<!--TRACE-->.*?<!--/TRACE-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "下面是早先在 q=34 下测的表。"; assert s.count(anchor) == 1
    s = s.replace(anchor, block + anchor)
open(p, "w").write(s); print(text[:3000])
