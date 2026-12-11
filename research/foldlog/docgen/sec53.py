import json, sys
import os as _os, sys as _sys; _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from scale_model import probe_bytes as _pb
pm34 = _pb(34)['total'] / 1e3; pi34 = _pb(34)['index'] / 1e3; pm37 = _pb(37)['total'] / 1e3
root = sys.argv[1]; R = root + "/research/foldlog/results/"
import glob, statistics as _st
c = json.load(open(R + "compare_fmn.json")); se = c["same_epochs"]
_runs = sorted((d for d in (json.load(open(f)) for f in glob.glob(R + "ledger_feb2026_*_q121.json")) if d["tb"] == 40), key=lambda d: d["m"]); _big = _runs[-1]
led_epoch = _st.median(x[1] for x in _big["series"][:216]) / 1e3; led_flush = max(x["multiproof_bytes"] + x["digest_bytes"] for d in _runs for x in d["flushes"]) / 1e6
led_lookup = _big["lookup_mean_bytes"] / 1e3; led_store = _big["storage_bytes_per_entry"]; day = c["whatsapp_day"]; fl = c["fmn_latest_value_proof_kb_by_leaves_since"]; mon = c["fmn_monitoring_kb_median"]
mk = sorted(mon, key=int)
def _tr(f): return json.loads(open(R + f).read().strip().splitlines()[-1])
_tu, _tq = _tr("traceg_feb2026_216epochs_q121.json"), _tr("traceg_feb2026_216epochs_q67.json")
def _med(t, k): return _st.median(b[k] for b in t["series"])
tu_p, tu_m, tq_p, tq_m = _med(_tu, 1) / 1e6, _med(_tu, 2) / 1e6, _med(_tq, 1) / 1e6, _med(_tq, 2) / 1e6; _fmed = se['fmn_kb']['median'] * 1e3
_gl = [json.loads(open(f).read().strip().splitlines()[-1]) for f in glob.glob(R + "ledgerg_feb2026_*.json")]
gfl_lo = min(x["multiproof_bytes"] for d in _gl for x in d["flushes"]) / 1e6; gfl_hi = max(x["multiproof_bytes"] for d in _gl for x in d["flushes"]) / 1e6
text = f"""### 5.3 具体数字

工作负载是 Forget-me-not 的作者公开的 WhatsApp 日志（2026-02-01）：每 30 秒一期，每期中位数 {int(day['updates_per_epoch_median']):,} 次密钥操作。AKD 与 Forget-me-not 两行来自该日志和作者的结果文件，对应 WhatsApp 的真实规模；Aegon 一行是其论文报告的数字；本文两行是同一份日志的重放实测（码率 1/8，字典最终约 200–400 万条），**规模小五个数量级**；每行先给加入钉值和 3.8 节的改动之前、q=121 的数字，再给现在的证明格式下两档参数的数字。

| | 每期审计证明（中位数） | 查最新值的证明 | 监控 | 服务器存储 |
| --- | ---: | ---: | ---: | ---: |
| AKD（WhatsApp 实际日志） | {se['akd_kb']['median'] / 1e3:.1f} MB | 约 6 KB（OPTIKS）到 18 KB（Aegon 测的 AKD） | 一年约 0.5–1 MB | 线性 |
| Forget-me-not | {se['fmn_kb']['median']:.1f} KB | {fl['<1e7']['median']:.0f}–{fl['>=1e10']['median']:.0f} KB，随其后新增叶子数增长，最大 {fl['>=1e10']['max']:.0f} KB | {mon[mk[0]]:.1f} KB（6 小时）到 {mon[mk[-1]]:.1f} KB（一个月） | 朴素 144 PB，时空折中未实现 |
| Aegon | <30 KB | 5.1 KB | 约 5 KB | 每分片约 9 GB 密钥 |
| 本文，折叠路径字典（第 2 节） | 此前 {se['ours_kb']['median'] / 1e3:.2f} MB（{se['ours_kb']['min'] / 1e3:.2f}–{se['ours_kb']['max'] / 1e3:.2f}）；现在 q=121：{tu_p:.2f} MB，多路径编码 {tu_m:.2f} MB；q=67：{tq_p:.2f} MB，多路径编码 {tq_m:.2f} MB | {se['ours_lookup_bytes'] / 1e3:.1f} KB 一条路径 | 一次查询 | 每条 {se['ours_persistent_bytes_per_entry']:,} 字节 |
| 本文，标签账本（第 8 节） | {led_epoch:.1f} KB 的标签流，另加每 M 次更新一份冲刷证明（此前至多 {led_flush:.1f} MB；现在 {gfl_lo:.1f}–{gfl_hi:.1f} MB，多路径编码，3.8 节） | {led_lookup:.1f} KB | 一次查询 | 每条 {led_store:,} 字节 |

按这些数字，在今天 WhatsApp 的更新量上：

- 每期审计（折叠路径字典）：此前的格式下比 AKD 小约 {se['akd_kb']['median'] / se['ours_kb']['median']:.0f} 倍，比 Forget-me-not **大约 {se['ours_kb']['median'] / se['fmn_kb']['median']:.0f} 倍**；现在的格式下比 Forget-me-not 大 {tq_m * 1e6 / _fmed:.0f}–{tu_m * 1e6 / _fmed:.0f} 倍（多路径编码；逐条路径计是 {tq_p * 1e6 / _fmed:.0f}–{tu_p * 1e6 / _fmed:.0f} 倍），比 AKD 小 {se['akd_kb']['median'] * 1e3 / (tu_p * 1e6):.0f}–{se['akd_kb']['median'] * 1e3 / (tq_m * 1e6):.0f} 倍。下面的交叉点是按此前的格式测的，现在的格式下没有重测。两者的交叉点在每个审计间隔约 {c['crossover_updates_per_interval_vs_fmn_m30'] / 1e6:.1f}–{c['crossover_updates_per_interval_vs_fmn_m27'] / 1e6:.1f} 百万次更新（第 4 节的间隔表，实测到每期 100 万次），是 WhatsApp 现在每期更新量的约 100 倍。
- 查最新值：**两边的规模不同，不能直接相除。** 本文的 6.9–7.8 KB 是在几百万条上测的；Forget-me-not 的数字是在 2^34 个叶子的森林上测的（它的成员证明部分中位数 {c['fmn_membership_part_kb_median']:.0f} KB，另有随其后新增叶子数增长的不成员部分，合计几百 KB）。按公式把本文推到 2^34 条（索引各层都有表的最坏情形；没有运行，而且 Goldilocks 域放不下这么大的表，见第 6 节）：一次探测约 {pm34:.0f} KB，其中折叠路径约 {pi34:.0f} KB；10^11 条时约 {pm37:.0f} KB。所以在同一规模上，本文的一次探测与它的成员证明同一量级、略小；差别在于本文没有随时间增长的那一部分，查最新值不会涨到几百 KB。与 AKD（6–18 KB）相比本文更大。本文的数字是一条路径；更新很多的用户要多探测几组。
- 监控：一个月以内两者相当，更久之后本文不增长。
- 服务器存储：本文是线性的，每条约 1.3 KB，比 Merkle 前缀树大一个数量级；Forget-me-not 需要保存各节点的过滤器，作者给出的朴素数字是 144 PB。
- 相对 Aegon 和 IronDict，本文各项都更大，好处只在假设上：没有配对、没有可信设置。

所以在只用哈希的路线里：折叠路径字典的审计与更新数无关，但在现在的实际更新量上每期审计比 Forget-me-not 大得多；标签账本的每期审计与 Forget-me-not 同一量级（细节和限制见第 8 节和 3.8 节），查询和监控不随时间增长（同一规模上单次探测与它的成员证明同量级，见上），存储是线性的而它的朴素数字是 144 PB。两者的规模都只测到几百万条。

"""
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
i = s.index("### 5.3 具体数字"); j = s.index("### 5.4 各部分的来源")
s = s[:i] + text + s[j:]
open(p, "w").write(s); print(text[:1500])
