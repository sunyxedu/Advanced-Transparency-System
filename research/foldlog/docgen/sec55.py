"""Section 5.5 of the write-up: item-by-item comparison with Merkle^2 (its numbers are quoted from the paper, ours come from results/)."""
import csv, glob, json, re, statistics as st, sys
root = sys.argv[1]; R = root + "/research/foldlog/results/"
c = json.load(open(R + "compare_fmn.json")); se = c["same_epochs"]
runs = sorted((d for d in (json.load(open(f)) for f in glob.glob(R + "ledger_feb2026_*_q121.json")) if d["tb"] == 40), key=lambda d: d["m"]); big = runs[-1]
stream_med = st.median(x[1] for x in big["series"][:216]); flush = max(x["multiproof_bytes"] + x["digest_bytes"] for d in runs for x in d["flushes"])
upd = c["whatsapp_day"]["updates_per_epoch_median"]; amort = flush * upd / big["m"]
_all = [json.load(open(f)) for f in glob.glob(R + "ledger_feb2026_*_q121.json")]
pmin = min(y["prove_s"] for d in _all for y in d["flushes"]); pmax = max(y["prove_s"] for d in _all for y in d["flushes"])
_jl = [json.load(open(f)) for f in glob.glob(R + "ledgerf_feb2026_*_q67.json")]; jflush = max(x["multiproof_bytes"] + x["digest_bytes"] for d in _jl for x in d["flushes"])
_tj = json.load(open(R + "tracef_feb2026_216epochs_q67.json")); jep = st.median(b[1] for b in _tj["series"])
M2_AUD, M2_LOOK, M2_MK, M2_MON = 654, 9.8, 3.8, 22.9          # Merkle^2, Table III (bytes, KB, KB, KB); Table II: append 4.39 ms; Section IX-A: 22 GiB for 2^20 pairs
text = f"""### 5.5 与 Merkle² 的逐项对比

Merkle²（Hu 等，IEEE S&P 2021）是只用哈希的路线里渐近界最好的已发表构造。下表它的一列取自原文表 I–III 和第 IX 节（预先插入 10^6 条后的实测；内存一项是 2^20 条）。本文两列是在 WhatsApp 日志上的实测（最多约 400 万条，码率 1/8，q=121；q=67 那一档的数字见 3.7 节）。两边不是同一台机器、同一份数据，只能比较量级。b 是每期更新数，a 是每层折叠的比特数，c 是块大小。

| | Merkle² | 本文，标签账本（第 8 节） | 本文，折叠路径字典（第 2 节） |
| --- | --- | --- | --- |
| 服务器存储 | O(n log n) 个节点；2^20 条约 22 GiB | O(n)；每条 {big['storage_bytes_per_entry']:,} 字节 | O(n)；每条 {se['ours_persistent_bytes_per_entry']:,} 字节 |
| 追加 | 摊还 O(log²n) 次哈希；端到端 4.39 ms | 每期只排序和追加；每 M 次更新出一份冲刷证明，实测一份 {pmin:.0f}–{pmax:.0f} 秒（32 线程） | 每期出一份合并证明 |
| 查最新值 | O(log²n) 个哈希；{M2_LOOK} KB，另需主密钥 {M2_MK} KB（可缓存） | O(log²n/a) 个哈希；{big['lookup_mean_bytes'] / 1e3:.1f} KB；标签有 u 条时 2⌈log₂(u/c+1)⌉ 次探测 | O(log²n/a) 个哈希；{se['ours_lookup_bytes'] / 1e3:.1f} KB |
| 所有者监控 | 每条记录在系统整个生命周期内 O(log²n)；{M2_MON} KB | 读自上次检查以来的可见条目；没有新条目时是一次查询 | 一次查询 |
| 审计者，每期 | O(log n) 个哈希；{M2_AUD} 字节 | Θ(b) 个短标签；中位数 {stream_med / 1e3:.1f} KB，另加每 M 次更新一份约 {flush / 1e6:.1f} MB 的证明（M={big['m'] / 1e4:.0f} 万时摊到每期约 {amort / 1e3:.0f} KB；q=67 那一档约 {jflush / 1e6:.1f} MB） | O(λ·log²n/a) 个哈希，与 b 无关；中位数 {se['ours_kb']['median'] / 1e3:.2f} MB（q=67 那一档 {jep / 1e6:.2f} MB） |
| 假设 | 抗碰撞哈希；**所有者长期持有签名密钥**（签名链或主密钥，原文假定主密钥不更换）；审计者只验证外层时间树只增，各前缀树的内容由所有者自己检查 | 随机预言机；所有者不持密钥；索引的正确性由审计者验证 | 同左 |

- 存储少一个 log n 因子，这是唯一严格的渐近改进。实测每条小一个数量级以上；Merkle² 的作者说明其实现的常数偏大，所以这个倍数不能全算作结构上的差别。
- 查询和监控与 Merkle² 同阶，只差常数 a。
- 审计比 Merkle² 大。标签账本的标签流中位数是它的约 {stream_med / M2_AUD:.0f} 倍，并且随每期更新数线性增长；折叠路径字典每期大三个数量级，但与更新数无关。原因在模型：Merkle² 的审计者不检查索引内容，值的真实性靠所有者的签名链；去掉“用户持有长期密钥”这个假设后，索引的正确性必须由审计者承担，要么是线性的数据流，要么是简洁证明。
- 服务器的计算比 Merkle² 重得多。
- 在 Merkle² 自己的模型里（所有者签名并监控，审计者只查只增），`docs/AUDITOR_FREE_MONITORING_BARRIER_2026_11_29.md` 给出了一个模型内的下界：按时间分段、每段一棵独立索引的哈希森林里，查询与所有者监控两者中较大的一个至少是 (1/4−o(1))·log²n/log log n 个节点。本文没有在那个模型里给出更好的构造。

所以相对 Merkle²，本文是另一个设定下的另一个折中，不是全面的改进。

"""
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--M2-->\n" + text + "<!--/M2-->\n\n"
if "<!--/M2-->" in s: s = re.sub(r"<!--M2-->.*?<!--/M2-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "## 6. 没有确立的事"; assert s.count(anchor) == 1
    s = s.replace(anchor, block + anchor)
open(p, "w").write(s); print(text)
