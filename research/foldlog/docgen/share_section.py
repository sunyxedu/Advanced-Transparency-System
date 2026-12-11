"""Section 3.8 of the write-up: merged helper/quotient commitments and query positions shared by the merge proof and the chain audit.
Numbers: results/ledgerf_* and tracef_* (before), results/ledgerg_* and traceg_* (after), attack lines from results/final_checks.txt."""
import csv, glob, json, os, re, statistics as st, sys
root = sys.argv[1]; R = root + "/research/foldlog/results/"
fm = [float(r["our_proof_kb"]) * 1000 for r in csv.DictReader(open(root + "/tmp/forget-me-not-2026/kt_compare_feb_verify.csv"))]
def L(f):
    s = open(R + f).read().strip(); assert s, "empty result file " + f
    return json.loads(s.splitlines()[-1])
def led(d):
    n = d["epochs"]; stream = sum(x[1] for x in d["series"]); fl = [f["multiproof_bytes"] + f["digest_bytes"] for f in d["flushes"]]
    assert d["epochs_ok"] == "%d/%d" % (n, n) and d["lookups_ok"].split("/")[0] == d["lookups_ok"].split("/")[1], "a run did not verify"
    plain = [f["merge_bytes"] + f["chain_audit_bytes"] + f["digest_bytes"] for f in d["flushes"]]
    return dict(ratio=(stream + sum(fl)) / sum(fm[:n]), ratio_plain=(stream + sum(plain)) / sum(fm[:n]), fl=fl, look=d["lookup_mean_bytes"], nf=len(fl), stream=stream, fmn=sum(fm[:n]))
cfgs = [("216ep_m250000_tb40", "25 万", 40), ("216ep_m980000_tb40", "98 万", 40), ("450ep_m1900000_tb40", "190 万", 40), ("450ep_m1900000_tb36", "190 万", 36), ("450ep_m3900000_tb40", "390 万（单次）", 40)]
rows = ["| 冲刷间隔（更新数） | 标签比特 | 冲刷证明：此前 | 冲刷证明：现在 | 合计 ÷ Forget-me-not：此前 | 现在 | 现在，不做多路径编码 |", "| --- | --- | --- | --- | --- | --- | --- |"]; cut = []; best = {}
for c, name, tb in cfgs:
    a, b = led(L("ledgerf_feb2026_%s_q67.json" % c)), led(L("ledgerg_feb2026_%s_q67.json" % c))
    assert a["look"] == b["look"] and a["stream"] == b["stream"] and a["nf"] == b["nf"]
    fmt = lambda x: "–".join(sorted({"%.2f" % (min(x["fl"]) / 1e6), "%.2f" % (max(x["fl"]) / 1e6)})) + " MB"
    rows.append("| %s | %d | %s | %s | %.3f | **%.3f** | %.3f |" % (name, tb, fmt(a), fmt(b), a["ratio"], b["ratio"], b["ratio_plain"])); cut.append(1 - sum(b["fl"]) / sum(a["fl"])); best[c] = (a["ratio"], b["ratio"])
ta, tb_ = L("tracef_feb2026_216epochs_q67.json"), L("traceg_feb2026_216epochs_q67.json")
med = lambda t, k: st.median(x[k] for x in t["series"]); fmed = st.median(fm[:len(tb_["series"])])
assert ta["transitions_ok"] == tb_["transitions_ok"] and tb_["transitions_ok"].split("/")[0] == tb_["transitions_ok"].split("/")[1]
# the unique-decoding setting (q = 121) on the same layout, if those runs exist (run_final_g121.sh)
u_cfgs = [("216ep_m980000_tb40", "ledger_feb2026_216ep_m980000_tb40_q121.json", "98 万", 40), ("450ep_m1900000_tb40", "ledger_feb2026_450ep_m1900000_tb40_q121.json", "190 万", 40),
          ("450ep_m1900000_tb36", "ledger_feb2026_450ep_m1900000_tb36_q121.json", "190 万", 36), ("450ep_m3900000_tb40", "ledgerv4_feb2026_450ep_m3900000_tb40_q121.json", "390 万（单次）", 40)]
urows = []; utext = ""
if all(os.path.exists(R + "ledgerg_feb2026_%s_q121.json" % c) and os.path.getsize(R + "ledgerg_feb2026_%s_q121.json" % c) > 0 for c, _, _, _ in u_cfgs):
    urows = ["| 冲刷间隔（更新数） | 标签比特 | 冲刷证明：此前 | 冲刷证明：现在 | 合计 ÷ Forget-me-not：此前 | 现在 | 现在，不做多路径编码 |", "| --- | --- | --- | --- | --- | --- | --- |"]
    fmt = lambda x: "–".join(sorted({"%.2f" % (min(x["fl"]) / 1e6), "%.2f" % (max(x["fl"]) / 1e6)})) + " MB"
    for c, oldf, name, tb in u_cfgs:
        a, b = led(L(oldf)), led(L("ledgerg_feb2026_%s_q121.json" % c)); assert a["nf"] == b["nf"] and a["stream"] == b["stream"]
        urows.append("| %s | %d | %s | %s | %.3f | **%.3f** | %.3f |" % (name, tb, fmt(a), fmt(b), a["ratio"], b["ratio"], b["ratio_plain"]))
    utext = "**同样的改动，q=121（唯一解码那一档；它的论证不依赖 Johnson 界以内的互相关一致性上界）。** `run_final_g121.sh`，24 线程；“此前”是 8.4 节的各次运行。\n\n" + "\n".join(urows) + "\n\n"
    tu_new = R + "traceg_feb2026_216epochs_q121.json"
    if os.path.exists(tu_new) and os.path.getsize(tu_new) > 0:
        tu0, tu1 = L("trace_feb2026_216epochs_q121.json"), L("traceg_feb2026_216epochs_q121.json"); assert tu1["transitions_ok"].split("/")[0] == tu1["transitions_ok"].split("/")[1]
        utext += "折叠路径字典的每期证明在这一档：按逐条路径计，中位数从 %.2f MB 降到 %.2f MB；多路径编码后从 %.2f MB 降到 %.2f MB，是 Forget-me-not 中位数的 %.0f 倍（此前 %.0f 倍）。全部转移通过验证（%s）。\n\n" % (
            st.median(x[1] for x in tu0["series"]) / 1e6, st.median(x[1] for x in tu1["series"]) / 1e6, st.median(x[2] for x in tu0["series"]) / 1e6, st.median(x[2] for x in tu1["series"]) / 1e6,
            st.median(x[2] for x in tu1["series"]) / st.median(fm[:len(tu1["series"])]), st.median(x[2] for x in tu0["series"]) / st.median(fm[:len(tu0["series"])]), tu1["transitions_ok"])
# one configuration again on the final code (after the protocol changes that followed the last reviews)
htext = ""
if os.path.exists(R + "ledgerh_feb2026_216ep_m980000_tb40_q67.json"):
    hg, hh = L("ledgerg_feb2026_216ep_m980000_tb40_q67.json"), L("ledgerh_feb2026_216ep_m980000_tb40_q67.json")
    same_plain = all(a["merge_bytes"] == b["merge_bytes"] and a["chain_audit_bytes"] == b["chain_audit_bytes"] and a["epoch"] == b["epoch"] for a, b in zip(hg["flushes"], hh["flushes"])) and [x[1] for x in hg["series"]] == [x[1] for x in hh["series"]]
    dmulti = max(abs(a["multiproof_bytes"] / b["multiproof_bytes"] - 1) for a, b in zip(hg["flushes"], hh["flushes"]))
    assert hh["epochs_ok"] == hg["epochs_ok"] and hh["lookups_ok"] == hg["lookups_ok"] and hh["lookup_mean_bytes"] == hg["lookup_mean_bytes"]
    htext = "上面各表是在最后几处协议改动（查询链的转录吸收层号、参数检查、摘要的结构检查）之前测的。那些改动不增减证明里的任何字节；用最后的代码重跑了每 98 万次更新冲刷一次这一档作为核对：全部 %s 期的摘要与审计者的相同，标签流和两份冲刷证明按逐条路径计的大小%s，多路径编码后的大小相差不超过 %.1f%%（查询位置变了，去重的结果随之略有不同），查询证明的大小相同。\n\n" % (hh["epochs_ok"].split("/")[0], "逐字节相同" if same_plain else "**不同**", 100 * dmulti)
chk = open(R + "final_checks.txt").read().splitlines()
def jline(mode, q):
    for ln in chk:
        if ln.startswith("{") and '"mode":"%s"' % mode in ln and '"q":%d,' % q in ln and "predicted_attempts_each_without_pins" in ln: return json.loads(ln)
    raise SystemExit("missing ambiguity line %s q=%d" % (mode, q))
from math import log2
def fmn_bytes(n): return n * 2 * (log2(2 ** 27 / (2 * n)) + 2) / 8
fmn_cross = next(n for n in range(10000, 4000000, 1000) if fmn_bytes(n) >= med(tb_, 2))
def cline(pat):
    for ln in chk:
        m = re.search(pat, ln)
        if m: return m
    raise SystemExit("missing in final_checks.txt: " + pat)
_sl = [json.loads(l) for l in open(R + "ambiguity_slots.jsonl") if l.strip()]; assert all(d["forgeries"] == d["runs"] and d["positions"].startswith("shared") for d in _sl)
slots = "；".join("q=%d、公布 %s 的钉值：%d 次实验全部成功，平均 %.0f 次尝试（ρ^{−q}=%d）" % (d["q"], "A" if d["mode"] == "pinAs" else "B", d["runs"], d["mean_merge_attempts"], d["predicted_attempts_with_pins"]) for d in _sl)
te = next(json.loads(ln) for ln in chk if ln.startswith("{") and '"strategy":"two transitions' in ln); assert te["forgeries"] == te["runs"]
bs = cline(r"batchsize: transitions re-proved with another batch-table size: tried=(\d+) accepted=(\d+)")
ap = cline(r"altproof: other audits of the same transition with the canonical target: tried=(\d+) accepted by Rust=(\d+) \| other target levels: tried=(\d+) accepted by Rust=(\d+)"); assert ap.group(4) == "0"
so = jline("sharedonly", 3); assert so["forgeries"] == so["runs"], "expected the attack to succeed at this tiny q"
text = f"""### 3.8 合并承诺与共用查询位置

这一节是两处只影响常数的改动，都不改变论证的结构；它们把冲刷证明和每期证明缩小了约三成。这一节写成之后被两轮模型审阅看过：审阅 F 攻击它的代码（9.7 节），审阅 G 核对它的两条论断（9.8 节）；两者都没有找到可靠性问题，审阅 F 指出了下面“哪些字段有唯一的取值”一段所纠正的说法。

**合并承诺。** 一份合并证明里，各表的辅助列原先各有一棵 Merkle 树，商列也各有一棵，每次查询要为每张表各带三条认证路径。现在全部辅助列放进一棵树，全部商列放进另一棵。树的结点按“位置的低位”排列：深度 d 处编号 r 的结点代表所有模 2^d 余 r 的位置，它的两个孩子是深度 d+1 处的 r 和 r+2^d；定义域大小为 2^d 的那些表在位置 r 的行（按表的次序拼接）的哈希并入这个结点。折叠映射把 D_i 中下标 x 的点送到 D_{{i−1}} 中下标 x mod |D_{{i−1}}| 的点，所以一条折叠路径在各层经过的位置，正好是这棵树里一条从根到叶的路径上的结点：每次查询一条认证路径就打开所有表的辅助行，另一条打开所有商行。把不同规模的矩阵并进一棵树是 Plonky3 的混合矩阵承诺（MerkleTreeMmcs）的做法，不是新的；这里只是它恰好与折叠路径的位置关系相合。

**共用查询位置。** 一次转移有两组查询：合并证明的 q 次，新折叠链审计的 q 次。原先两组位置各自由自己的转录产生，被重写各层的表行两边各打开一次。现在服务器先建好新表和新链；合并证明在自己的承诺阶段结束之后吸收这份证明的**陈述**，再抽 q 个 64 比特数 u_1,…,u_q。陈述是一个哈希，覆盖：证明的种类（转移、冲刷、跳跃、整链审计），旧摘要和新摘要的每一个字段（期号、各层的表根与钉值、链各层的根、层钉值、最终多项式），以及新链转录的终态。合并证明在第 i 层的表上查询位置 u_k mod |D_i|；链审计的第 k 条路径从 u_k mod |D_top|（整链审计）或 u_k mod m_start（后缀审计）出发，它在每个被重写的层 i 上经过的正是同一个位置。这些层的表行已由合并证明打开并对新表的根验证过，链审计不再重复；未被重写的层的行仍由链审计自己带。读者的查询不变。跳跃证明同样在抽位置之前吸收它的陈述（两端的摘要）；单独的整链审计由链转录吸收陈述（这份摘要）之后再抽位置。

**为什么吸收的是整个陈述。** 原先合并证明只吸收新链转录的终态。验证者的各项检查只读它需要的字段：转移和冲刷只读旧摘要里目标层以下的表和被沿用的层；冲刷没有批表，新旧两个期号不进入任何转录；跳跃证明不读两端的链；整链审计不读期号。于是同一份证明对这些字段取别的值的摘要也被接受。审阅 I 给了例子（把旧摘要的最终多项式换掉、把冲刷两端的期号从 1→2 改成 1000→1001、把被整链审计的摘要的期号改掉，证明都照样通过），并指出我的 Python 审计者自带的检查在这些例子上是失败的。它没有找到由此而来的伪造：审计者传入的旧摘要是它自己保存的，转移和跳跃证明原本就绑定期号。现在一份证明只对一对确定的摘要成立；同样的例子现在全部被拒绝（第 9 节）。剩下不受约束的只有一种：两端在第 t 层及以下都没有表的跳跃，它不带证明，验证者直接比较两个摘要的表根，本来就没有转录。
读者的查询证明（一条折叠路径）没有抽位置这一步，无从吸收陈述；它是关于摘要里的表和链的陈述，字典的读者另外核对条目的期号不超过摘要的期号，账本的读者不读索引摘要自己的期号。

**论证为什么不变（我写的，未经审阅）。**

- 合并承诺：结点哈希带各自的域分隔，哪些深度并入表行由公开参数决定，树形固定。抗碰撞假设下，每个（深度, 位置）上并入的行哈希唯一，也就是每张表的每个位置绑定一行，与各表各一棵树时相同。
- 共用位置：随机预言机模型里，u_k 是“合并证明承诺阶段的全部转录，加陈述”的哈希，陈述里有新链转录的终态。对合并论证，它们在其全部承诺之后抽取；对链，它们在链的全部承诺（各层的根、层钉值、最终多项式都已进入链转录的终态）之后抽取；对每个 k≤64，u mod 2^k 均匀。逐轮可靠性的最后一轮里，“坏状态”是“合并论证处于坏状态，或链处于坏状态”；离开坏状态的概率不超过两者各自查询阶段误差中较大的一个（两组查询是相关的，但界只用到其中一个论证）。所以查询阶段的误差既不相加也不变差，承诺阶段的误差各自不变。攻击者重取位置的办法从“改链里一个未打开的位置”变成“改合并证明里一个未打开的位置”，每次尝试仍是一次抽样。
- 取自合并证明的表行：验证者使用它之前对新表的根验证它的认证路径（与合并证明是否通过无关），并核对链路径在该层经过的正是 u_k mod |D_i|；同一行在链审计里再出现则拒绝，所以共用位置没有给转移的写法增加新的自由度。

**一个附带的观察。** 3.5 节的单期歧义攻击利用的正是两组查询互相独立：攻击者让合并证明和链审计各自在“只落到对自己有利的位置”时通过，两段各约 ((1+ρ)/2)^{{−q}} 次尝试。位置共用之后，即使不带任何钉值，两者也必须在同一组位置上同时通过：q={so['q']} 时 {so['runs']} 次实验平均 {so['mean_merge_attempts']:.0f} 次尝试才伪造成功（ρ^{{−q}}={so['predicted_attempts_with_pins']:.0f}；位置独立时每段约 {so['predicted_attempts_each_without_pins']:.1f} 次）。这只对单期攻击成立。同一张表在以后各期还会被别的证明使用（下一期的合并证明把它当输入，后缀审计沿用旧层），那些证明的位置并不共用，3.7 节跨期的攻击不受影响，所以钉值不能省。

这个观察的范围很窄。审阅 F 给出了位置共用、不带钉值时的一个两期攻击：第一期的合并证明和链都按码字 A 做，第二期是一个没有更新的期，它的链按码字 B 重建并做整链审计；受害者的条目消失，别的标签不受影响，每期的代价仍是约 ((1+ρ)/2)^{{−q}}（q={te['q']} 时 {te['runs']} 次实验 {te['forgeries']} 次成功，两期平均各 {te['mean_attempts_epoch1']:.0f} 和 {te['mean_attempts_epoch2']:.0f} 次尝试，预计 {te['predicted_each_((1+rate)/2)^-q']:.1f}）。所以不带钉值时共用位置不提供保护。带钉值时，3.7 节的 `ambiguity pinA/pinB` 两个攻击者在位置共用之后按它们的做法本来就不可能成功（审阅 F 的分析：它们的最终多项式是按非槽位的点插值的，在那些点上合并证明要求承诺字等于 A 而链要求等于 B），所以它们“没有伪造成功”不说明什么，它们不是最强的攻击者。按审阅 F 的分析我实现了更强的那一个（`foldlog ambiguity Q RUNS SEED pinAs|pinBs`）：不一致的那条链的最终多项式改为按槽位点插值；槽位点上混合字与两个码字都一致（受害者的槽除外），所以只要抽到的 q 个位置全是槽位点，合并证明和链审计就同时通过，受害者的条目消失。它在现在的协议（三种钉值、位置共用）下确实伪造成功，代价约 ρ^{{−q}}：{slots}。这与 3.7 节第二种策略（`chainamb lpB`）是同一个量级，是目前已知最好的攻击；q=67 时 ρ^{{−q}}=2^201，而论证给出的界是 2^−100，两者之间的差距没有变。另外，位置共用之后重取链审计的位置只需要重做合并证明（空期里它很小），每次尝试比以前便宜；界是按随机预言机的查询次数算的，不受影响。

**哪些字段有唯一的取值，哪些没有。** 验证者对下面这些只接受一个取值，它们都由两份摘要决定：目标层；后缀审计的起始层（目标层的上一层）和整链审计的起始层（最高层）；跳跃证明的层号字段；冲刷消息的切点和留下的位置；摘要里不用的字段（第 0 层的链根和层钉值）；每个域元素和哈希的编码。下面这些是证明者的自由，一对摘要之间因此可以有许多份被接受的转移证明：批表取多大（审阅 F 把同一次转移用更大的批表重新出证，{bs.group(1)} 次里 {bs.group(2)} 次被接受）；后缀审计可用时改交整链审计（{ap.group(1)} 次里 {ap.group(2)} 次被接受；别的目标层 {ap.group(3)} 次里 {ap.group(4)} 次）；未被打开的位置上承诺了什么。被审计的对象是摘要，论证不需要转移证明唯一；我在这一节的上一版里写“一次转移仍只有一种编码”，那是错的。我原来的字段测试只在一份固定的证明上改字段，所以没有发现这一点。用 JSON 写出来的证明在文本层面也不唯一（空白、键的次序、重复的键、把 0 写成 −0、字符串里的转义都在解析时消失）；原型的线格式是定长字段，JSON 只是给 Python 对照用的交换格式，Python 验证器保证的是解析之后的值只有一种被接受的形状。

**实测（q=67，同 3.7 节的各次运行，`run_final_g.sh`）。**

{chr(10).join(rows)}

冲刷证明的大小按多路径编码计（同一棵树上的认证路径去重后一起发送；编码和解码已实现，验证者解码后照常逐条核对，`FOLDLOG_CHECK_MULTI=1` 时核对每份证明的编码能还原并且大小与所报相同）；最后一列是不做这种编码、每条路径单独发送时的合计。冲刷证明合计缩小 {100 * min(cut):.0f}%–{100 * max(cut):.0f}%；标签流和查询证明不变。40 比特标签、每 190 万次更新冲刷一次时，同一段 450 期日志上的合计从 Forget-me-not 的 {best['450ep_m1900000_tb40'][0]:.2f} 倍降到 {best['450ep_m1900000_tb40'][1]:.2f} 倍。折叠路径字典的每期证明（同一段日志 {len(tb_['series'])} 期）：按逐条认证路径计，中位数从 {med(ta, 1) / 1e6:.2f} MB 降到 {med(tb_, 1) / 1e6:.2f} MB（Forget-me-not 中位数的 {med(ta, 1) / fmed:.0f} 倍降到 {med(tb_, 1) / fmed:.0f} 倍）；多路径编码后从 {med(ta, 2) / 1e6:.2f} MB 降到 {med(tb_, 2) / 1e6:.2f} MB（{med(ta, 2) / fmed:.0f} 倍降到 {med(tb_, 2) / fmed:.0f} 倍）。全部转移通过验证（{tb_['transitions_ok']}）。在每期约 1 万次更新的实际负载上，每期一份简洁证明仍然比它大一个数量级以上。按 Forget-me-not 的公式（每次更新 2·(log₂(m/2n)+2) 比特，m=2^27），它的审计在一个间隔约 {fmn_cross / 1e4:.0f} 万次更新时达到 {med(tb_, 2) / 1e6:.2f} MB；本文的证明在那样大的间隔上也更大（合并触及更高的层），所以交叉点在这之上，这一版没有重新测量。

{utext}{htext}这些都是常数因子：审计量随更新数的增长方式、查询的 O(log²N) 都没有变。这一节的各次运行用 24 线程（此前的是 32 线程），并且机器上同时有别的任务，所以出证和验证的时间不与此前的比较。

"""
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--SHARE-->\n" + text + "<!--/SHARE-->\n\n"
if "<!--/SHARE-->" in s: s = re.sub(r"<!--SHARE-->.*?<!--/SHARE-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "## 4. 实验"; assert s.count(anchor) == 1
    s = s.replace(anchor, block + anchor)
open(p, "w").write(s); print("\n".join(rows)); print("trace median %.3f -> %.3f MB (multi %.3f -> %.3f)" % (med(ta, 1) / 1e6, med(tb_, 1) / 1e6, med(ta, 2) / 1e6, med(tb_, 2) / 1e6))
