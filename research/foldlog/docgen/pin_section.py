"""Section 3.7 of the write-up (out-of-domain pins, parameters below the unique-decoding bound): text plus tables generated from
results/ambiguity_pins.jsonl, results/chain_ambiguity.jsonl, the ledger and trace runs at q = 67 (ledgerf_*, tracef_*: final protocol;
ledgerj_*, tracej_*: the intermediate protocol with full chain audits) and their q = 121 counterparts."""
import csv, glob, json, os, re, statistics as st, sys
from math import log2, sqrt, ceil
root = sys.argv[1]; R = root + "/research/foldlog/results/"; F = root + "/tmp/forget-me-not-2026/"
def L(f):
    p = R + f
    return json.loads(open(p).read()) if os.path.exists(p) and os.path.getsize(p) > 0 else None
fm = [float(r["our_proof_kb"]) * 1000 for r in csv.DictReader(open(F + "kt_compare_feb_verify.csv"))]
# ---- parameters
rho = 1 / 8; eta = 256; per = sqrt(rho) * (1 + 1 / eta); bits = -log2(per); q_j = ceil(100 / bits); q_u = ceil(100 / -log2((1 + rho) / 2))
def commit_err(logd, logm): return (logm) + log2((2 * (eta + .5) ** 5 + 3 * (eta + .5) * (1 - per) * rho) / (3 * rho ** 1.5) * 2 ** logd + (eta + .5) / sqrt(rho)) - 192
# ---- attack runs: table pins
amb = [json.loads(l) for l in open(R + "ambiguity_pins.jsonl") if l.strip()]
ta = ["| q | 钉值 | 攻击者公布的表钉值 | 运行次数 | 伪造成功 | 转移被接受 | 其后受害者的查询：被拒绝 / 显示为不存在 | 合并阶段平均尝试 | 折叠链阶段平均尝试 | 每阶段尝试上限 | 无钉值时每阶段的预测 |", "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
for a in amb:
    mode = a["mode"]; ta.append("| %d | %s | %s | %d | %d | %d | %d / %d | %.1f | %.1f | %s | %.1f |" % (a["q"], "关" if mode == "nopins" else "开", "—" if mode == "nopins" else ("含受害者条目的码字 A" if mode == "pinA" else "不含该条目的码字 B"),
        a["runs"], a["forgeries"], a["transitions_accepted"], a["then_victim_lookup_rejected"], a["then_victim_shown_absent"], a["mean_merge_attempts"], a["mean_chain_attempts"], a["attempt_cap_per_stage"] if a["attempt_cap_per_stage"] else "无", a["predicted_attempts_each_without_pins"]))
small = [a for a in amb if a["mode"] == "pinA" and a["q"] <= 3]
smalltxt = "；".join("q=%d 时折叠链阶段平均 %.0f 次尝试（无钉值时约 %.0f 次）" % (a["q"], a["mean_chain_attempts"], a["predicted_attempts_each_without_pins"]) for a in small)
assert all(a["forgeries"] == 0 for a in amb if a["mode"] != "nopins") and all(a["forgeries"] == a["runs"] for a in amb if a["mode"] == "nopins")
# ---- attack runs: chain layers
ca = [json.loads(l) for l in open(R + "chain_ambiguity.jsonl") if l.strip()]
MODE = {"suffix": "无层钉值，允许后缀审计", "full": "无层钉值，整链审计", "lpA": "层钉值；公布 g 的层钉值，下一期改用 g*", "lpB": "层钉值；公布 g* 的层钉值，当期就改用 g*"}
tc = ["| q | 协议与攻击者的做法 | 运行次数 | 伪造成功 | 第一期被接受 | 第二期被接受 | 受害者最终显示为不存在 | 第一期平均尝试 | 第二期平均尝试 | 每期尝试上限 | ((1+ρ)/2)^−q | ρ^−q |", "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
for a in ca:
    tc.append("| %d | %s | %d | %d | %d | %s | %d | %.1f | %s | %s | %.0f | %s |" % (a["q"], MODE[a["mode"]], a["runs"], a["forgeries"], a["stage1_accepted"], "—" if a["mode"] == "lpB" else str(a["stage2_accepted"]),
        a["victim_shown_absent_after_stage1"] if a["mode"] == "lpB" else a["victim_shown_absent_after_stage2"], a["mean_stage1_attempts"], "—" if a["mode"] == "lpB" else "%.1f" % a["mean_stage2_attempts"],
        a["attempt_cap_per_stage"] if a["attempt_cap_per_stage"] else "无", a["predicted_attempts_each_with_suffix_audits"], f"{int(a['predicted_attempts_at_rate_power']):,}"))
sfx = [a for a in ca if a["mode"] == "suffix"]; lpb = [a for a in ca if a["mode"] == "lpB" and a["forgeries"] > 0]; lpa = [a for a in ca if a["mode"] == "lpA"]
assert all(a["forgeries"] == a["runs"] for a in sfx) and all(a["forgeries"] == 0 for a in ca if a["mode"] in ("full", "lpA"))
lpbtxt = "；".join("q=%d 时平均 %.0f 次尝试（ρ^−q=%d，((1+ρ)/2)^−q≈%.0f）" % (a["q"], a["mean_stage1_attempts"], a["predicted_attempts_at_rate_power"], a["predicted_attempts_each_with_suffix_audits"]) for a in lpb)
# ---- ledger runs
def led(d):
    fl = d["flushes"]; n = d["epochs"]; stream = sum(x[1] for x in d["series"]); fb = sum(x["multiproof_bytes"] + x["digest_bytes"] for x in fl); fp = sum(x["merge_bytes"] + x["chain_audit_bytes"] + x["digest_bytes"] for x in fl)
    return dict(n=n, m=d["m"], tb=d["tb"], q=d["q"], nfl=len(fl), fmin=min(x["multiproof_bytes"] for x in fl), fmax=max(x["multiproof_bytes"] for x in fl), stream=stream, fb=fb, fp=fp, fmn=sum(fm[:n]),
                prove=(min(x["prove_s"] for x in fl), max(x["prove_s"] for x in fl)), ver=(min(x["auditor_verify_ms"] for x in fl), max(x["auditor_verify_ms"] for x in fl)), look=d["lookup_mean_bytes"], lver=d["lookup_verify_us"],
                ok=d["epochs_ok"].split("/")[0] == d["epochs_ok"].split("/")[1] and d["lookups_ok"] == "300/300", digest=d["digest_bytes"], state=d["auditor_state_max_bytes"])
rows = []
for name, uq, jq in [("216ep_m250000_tb40", "ledger", "ledgerj"), ("216ep_m980000_tb40", "ledger", "ledgerj"), ("450ep_m1900000_tb40", "ledger", "ledgerj"), ("450ep_m1900000_tb36", "ledger", "ledgerj"), ("450ep_m3900000_tb40", "ledgerv4", "ledgerv4")]:
    f = L("ledgerf_feb2026_%s_q67.json" % name); u = L("%s_feb2026_%s_q121.json" % (uq, name)); j = L("%s_feb2026_%s_q67.json" % (jq, name))
    if f and u and j: rows.append((led(u), led(j), led(f)))
assert len(rows) >= 4, "final-protocol ledger runs missing"
tl = ["| 运行 | TB | 冲刷间隔 M | 冲刷次数 | 每份冲刷证明（多路径编码）q=121 → q=67 | 合计 ÷ Forget-me-not 同期：q=121 → q=67 整链审计 → q=67 层钉值 | 出证时间（q=67） | 审计者验证冲刷（q=67） | 查询 q=121 → q=67 |", "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
for u, j, f in rows:
    tl.append("| %d 期 | %d | %s | %d | %.2f–%.2f MB → %.2f–%.2f MB | %.2f → %.2f → **%.2f** | %.0f–%.0f s | %.1f–%.1f s | %s → %s 字节 |" % (f["n"], f["tb"], f"{f['m']:,}", f["nfl"], u["fmin"] / 1e6, u["fmax"] / 1e6, f["fmin"] / 1e6, f["fmax"] / 1e6,
        (u["stream"] + u["fb"]) / u["fmn"], (j["stream"] + j["fb"]) / j["fmn"], (f["stream"] + f["fb"]) / f["fmn"], f["prove"][0], f["prove"][1], f["ver"][0] / 1e3, f["ver"][1] / 1e3, f"{u['look']:,}", f"{f['look']:,}"))
led_ok = all(f["ok"] for _, _, f in rows)
_s40 = L("ledger_stream_tb40.json"); stream40 = sum(b[1] + b[2] for b in _s40["series"]); day_updates = _s40["updates"]
multi = [r for r in rows if r[2]["nfl"] > 1 and r[2]["tb"] == 40]
bigu = max(u["fmax"] for u, _, _ in multi); bigf = max(f["fmax"] for _, _, f in multi)
mstar_u = day_updates * bigu / (sum(fm) - stream40); mstar_f = day_updates * bigf / (sum(fm) - stream40)
ratio_fb = st.mean(f["fb"] / u["fb"] for u, _, f in rows)
# ---- per-epoch proofs of the fold-path dictionary on the trace
def tr(t): s = t["series"]; return dict(med=st.median(b[1] for b in s), mn=min(b[1] for b in s), mx=max(b[1] for b in s), multi=st.median(b[2] for b in s), ver=st.median(b[5] for b in s), app=st.median(b[4] for b in s), ok=t["transitions_ok"], look=t["lookup_mean_bytes"], n=len(s), cu=t["catchups"])
U = tr(L("trace_feb2026_216epochs_q121.json")); J = tr(L("tracej_feb2026_216epochs_q67.json")); Fn = tr(L("tracef_feb2026_216epochs_q67.json")); fmed = st.median(fm[:Fn["n"]])
tt = ["| 参数与审计方式 | 每期证明中位数（最小–最大） | 多路径编码后 | ÷ Forget-me-not 同期中位数 | 审计者每期验证 | 服务器每期 | 跳过 215 期的追赶证明 |", "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
for name, x in [("q=%d，唯一解码，后缀审计" % q_u, U), ("q=%d，表钉值，整链审计" % q_j, J), ("q=%d，表钉值加层钉值，后缀审计（现在的协议）" % q_j, Fn)]:
    tt.append("| %s | %.2f MB（%.2f–%.2f） | %.2f MB | %.0f | %.0f ms | %.2f s | %.1f MB |" % (name, x["med"] / 1e6, x["mn"] / 1e6, x["mx"] / 1e6, x["multi"] / 1e6, x["med"] / fmed, x["ver"], x["app"], x["cu"][0]["catchup_bytes"] / 1e6))
TEXT = """### 3.7 钉值：唯一解码界以下的参数

**问题。** 3.5 节的歧义攻击来自一个事实：同一张表的承诺会被许多证明和每一次查询使用；被承诺的字若离两个码字 A、B 都不远，不同的证明可以各自认定不同的码字。前面各节的办法是把参数限制在唯一解码半径以内，码率 1/8 时要 q≥«q_u»。这一节换一个办法，使查询数可以降到 Johnson 界对应的 «q_j»。

**来源。** 用一个域外取值和对应的商把证明者绑到列表里唯一的码字，是 DEEP-FRI（Ben-Sasson、Goldberg、Kopparty、Saraf，ITCS 2020）引入的技术，STIR 和 WHIR 沿用。DEEP-FRIDA（Yang、Zhang、Deng，Cybersecurity 2026）用它证明 DEEP-FRI 在唯一解码界以外有打开一致性，场景是数据可用性采样里的单个码承诺；我只读过 ePrint 2026/1055 对那篇文章的描述，没有读原文。下面的钉值是同一种技术，不是新的。这里不同的是用法：在那些工作里域外点属于一个证明的转录，这里它属于承诺本身，记在摘要里，由以后所有用到这个承诺的证明和各期的查询链共同遵守，目的是让许多份转录指派同一个码字。另外，下面对后缀审计的攻击，以及由此而来的层钉值，是这里新增的。

**做法。** 三处用到钉值，都是“由承诺的根导出点，公布承诺在该点的取值，以后凡用到这个承诺的低次检验都带上对应的商”。

1. *层表的钉值。* 记表根为 r。点 z₀ 和系数 κ 由 r 经随机预言机导出；r 承诺了全部列，所以它们在各列确定之后才确定。服务器在摘要里公布 v=Σ_k κ^k·f_k(z₀)，f_k 是各列多项式。每个用到这张表的证明（合并、冲刷、跳跃）在送进 FRI 的组合里加一项 (Σ_k κ^k·f_k(X) − v)/(X − z₀)，它由查询点上本来就要打开的那一行算出，不增加任何打开；查询链在这一层的注入里加同一项，链的转录把根和钉值一起吸收。没有被重写的层，新旧摘要里的钉值必须相同。
2. *一次性承诺的钉值。* 批表只被一个合并证明使用，跳跃证明里每张新表的匹配位那一组列也只用一次。它们各自同样带一个钉值，随证明发送，在取多重集论证的挑战 γ、θ 之前进入转录。它们不是为了让多个证明一致，而是为了让多重集恒等式里的每个多项式在取挑战之前就确定（见下面的推论和误差预算）。
3. *折叠链各层的钉值。* 吸收第 i 层的树根 Q_i 之后取点 z_i，服务器在摘要里公布 y_i=g_i(z_i)，吸收 y_i 之后再取 α_i，下一层由 g_i 和它的商一起折叠得到：g_{i−1}=Fold_{α_i}(g_i)+α_i^{2^a}·Fold_{α_i}((g_i − y_i)/(X − z_i))+inj_{i−1}。新摘要沿用某一层时，这一层的 y_i 必须与旧摘要相同。

摘要每张层表、每个链层各多一个扩域元素（24 字节）；证明里的打开不变。文中 q=121 的各次运行是在加入钉值之前做的；钉值不改变打开的个数。加入钉值的那一版代码在同一组小规模参数上重跑过（`foldlog bench 32768 2048 3 3 3 6 121 4`）：合并证明 1,211,780 字节、链审计 434,148 字节，与加入之前逐字节相同；每次转移另多 24 字节（批表的钉值）；摘要从 558 字节变为 726 字节。（3.8 节的改动之后，同一条命令给出的是 864,540 和 245,388 字节，摘要仍是 726 字节。）

**引理 P。** 设 θ_J<1−√ρ（θ_J 是邻近参数，与 logUp 的挑战 θ 无关），L 是与被承诺的字在一个公共位置集合上相距不超过 θ_J 的交织码字的集合。除概率 |L|²·(n+列数)/|K| 外，L 中任意两个不同成员的钉值不同。对单个链层同理，概率是 |L|²·n/|K|。
*证明。* 两个不同成员至少有一列的多项式不同，于是 Σ_k κ^k·(C_k−C′_k)(z₀) 是 (κ, z₀) 的非零多项式，总次数小于 n+列数。z₀ 和 κ 在承诺之后均匀取得，由 Schwartz–Zippel 引理得到每一对的上界，再对各对取并。服务器可以反复更换承诺来重取 z₀ 和 κ，尝试 Q 次把这个界乘以 Q。∎

**推论（所有证明和所有查询说的是同一个码字）。** 一个带钉值商的证明被接受时，除 FRI 自身的可靠性误差外，各列在一个密度不小于 1−θ_J 的公共集合 S 上与某个交织码字 C 一致，钉值商在 S 上与一个低次多项式一致。因为 |S|>n，后者给出 Σ_k κ^k·C_k(z₀)=v。折叠链同理。由引理 P，C 就是 L 中钉值等于 v 的那个成员，与是哪一个证明、哪一期的链无关。层表、批表和匹配位各列的钉值都在取 γ、θ 之前进入转录，所以多重集恒等式里这些表的多项式由“取 γ、θ 那次查询的输入”加上各表的钉值点唯一确定。钉值点 (z₀, κ) 是随机预言机在另一个输入（表根）上的取值，它不进入合并证明和查询链的转录，敌手在取 γ、θ 时甚至可以还没有算过它；但它与 γ、θ 独立，对它的每个取值例外集合的大小都满足同一个上界，所以各步的概率估计不变（3.9 节）。辅助列和商多项式是在 θ 之后才承诺的，它们在取 λ、z 时还没有被钉住：取 λ 那一步要对辅助列的列表取并（多一个因子 ℓ），取 z 那一步要对辅助列和商列两个列表取并（多一个因子 ℓ²）；写出的论证见引理 3 末尾“唯一解码界以下”一段。

**为什么折叠链的层也要钉值：对后缀审计的攻击。** 只有表钉值时，如果新摘要的链只重测被重算的下半段（第 2 节的后缀审计），表钉值挡不住下面的攻击，代价仍是约 2·((1+ρ)/2)^−q 次尝试：

- 第一期重写第 L 层。服务器把受害者那一行的占用位清零后承诺这张表（只错一个位置，合并证明几乎必然查不到它）。记 g 为诚实的第 L 层链值，d 为这一行改动在受害者的点 x₀ 上给链值带来的差。取 δ(X)=c·(X^n−1)/(X−x₀)，n 是该层槽数：它的次数小于 n，在其余所有槽位点上为零，在 x₀ 处取值 d。服务器承诺的第 L 层是一个混合字：约一半的非系统陪集上取 g，其余陪集和全部系统陪集上取 g*=g+δ。下面各层按 g 生成。这一期的审计每条路径以 9/16 的概率通过；这时受害者的查询是被拒绝的。
- 第二期只重写 L 以下的层。服务器按 Fold(g*) 生成新的下半段。后缀审计只把旧的混合层的陪集折叠后与新的下半段比较，每条路径同样以 9/16 的概率通过。通过之后，受害者的折叠路径在上半段与被改过的那一行一致，在下半段与 g* 一致，于是查询被接受，而那条记录不见了。别的标签在槽位点上 g*=g，不受影响。

有两种办法堵住它。第一种是每个摘要的链都从顶层开始整条审计：一条路径在第 L 层既要与上半段一致（落在取 g 的陪集或系统陪集上），又要与下半段一致（落在取 g* 的陪集上），只剩系统陪集，概率是 ρ。我先实现的是这一种，代价是每期证明里链的部分变大。第二种是上面第 3 条的层钉值，现在的协议用的是它：第一期公布的 y_L 把这一层钉在一个码字上。服务器若公布 g 的取值，第二期按 g* 生成的下半段里商那一项 (g* − y_L)/(X − z_L) 不是低次的，通不过；若公布 g* 的取值并当期就按 g* 往下走，那么当期的每条审计路径都要落在承诺字既等于 g（与表一致）又按 g* 折叠的陪集上，只剩系统陪集，概率同样是 ρ。有了层钉值，后缀审计在唯一解码界以下可以照常使用。验证者按参数执行规则：没有层钉值时，q 小于唯一解码界对应的查询数就拒绝后缀审计；有层钉值时接受，并核对沿用层的钉值与旧摘要相同。

攻击和两种防御都已实现（`foldlog chainamb Q RUNS SEED suffix|full|lpA|lpB [CAP]`，表钉值始终开着）：

«tc»

没有层钉值而允许后缀审计时，攻击按 ((1+ρ)/2)^−q 的代价成功。整链审计或层钉值下，“公布 g 的钉值、下一期换 g*”这条路在给定的尝试次数内没有成功过；q=2 时第二期的审计会被碰运气通过，但那样得到的摘要下受害者的查询是被拒绝，不是“不存在”。“公布 g* 的钉值、当期就换”这条路在很小的 q 下能成功，代价与 ρ^−q 同量级而不是 ((1+ρ)/2)^−q：«lpbtxt»。这与上面的分析一致：层钉值没有让攻击不可能，它把每条路径的成功率从 9/16 降到了 1/8。

**一处自查出的错误。** 层钉值的第一版只折叠商：g_{i−1}=Fold((g_i − y_i)/(X − z_i))+inj_{i−1}。商低次只说明 g_i 的次数不超过 n_i，不是小于 n_i，多出来的一次还会逐层放大。这与第 3 节记录的“次数偏移”是同一类错误（只检验商，没有检验函数本身）。我在写这一节的论证时发现了它，在任何测量之前改成了现在的两项之和，并加了一个测试：把一张表的一列换成次数恰为 n、在槽位上取值不变的多项式，合并证明、链审计和查询都必须拒绝。

**参数。** 记号：θ_J 是邻近参数，η_J 是下面那个上界里的整数参数；它们与多重集论证的挑战 θ、批量组合的挑战 η 无关。取 θ_J=1−√ρ·(1+1/η_J)。查询阶段每次查询的误差是 1−θ_J。承诺阶段用 Ben-Sasson、Carmon、Haböck、Kopparty、Saraf（ePrint 2025/2055，下称 BCH+25）的互相关一致性上界（原文定理 4.6，“列表相关一致性”，取 M=m−1；Garreta、Mohnblatt、Wagner，ePrint 2025/1993，下称 GMW25，引理 2.4 转述的是同一个式子，我对照过两处）：一次把 m 个函数按同一个挑战的幂次组合时，误差不超过 (m−1)/|K|·[(2(η_J+½)⁵+3(η_J+½)·θ_J·ρ)/(3ρ^{3/2})·|D|+(η_J+½)/√ρ]，其中 η_J=max(⌈√ρ/(1−√ρ−θ_J)⌉, 3)。取 ρ=1/8、η_J=«eta»、|K|≈2^192：定义域 |D|=2^25（本文实验的最大值）、m≤2^12 时承诺阶段误差约 2^−«ce25»，|D|=2^32（Goldilocks 域上的最大值）时约 2^−«ce32»；每次查询 «bits» 比特，q=«q_j» 给出 «qbits» 比特。唯一解码时每次查询 «ubits» 比特，要 q=«q_u»。

这个上界只对“同一个挑战的幂次”这种组合方式陈述。协议里的组合都取这种形式：查询链每层是 (1, ξ_i, …, ξ_i^{c_i+1})，共 c_i+2 个函数；折叠是 α_i 的 2^{a+1} 个幂次；合并、冲刷、跳跃证明里，同一规模类的各张表的各项共用挑战 η 的一串互不相同的幂次，再与上层折叠来的函数按 (1, ξ_i) 组合。最后一点是独立审阅指出后改的：原先每张表另取一个独立的系数，所引的上界不覆盖那种组合。挑战按拒绝采样取得，在扩域上均匀。

误差预算（每个挑战一次，ρ=1/8，q=«q_j»，|D|≤2^32；列表大小 ℓ 按 Johnson 界 (τ−ρ)/(τ²−ρ)、τ=1−θ_J 计算不超过 «lj»，表里按 ℓ≤2^10 算；一次顶层合并的单元总数 C≈2^32.2，指纹长度 n_φ≤22，各表槽数之和约 2^30.2，每槽 B=4 个单元；记号同引理 3）：

| 项 | 依据 | 上界 |
| --- | --- | ---: |
| 查询阶段 | (1−θ_J)^q | 2^−«qbits» |
| 承诺阶段：每次组合、每层折叠 | BCH+25 的互相关一致性，m≤2^12（G=7 时一份跳跃证明里各表各项的总数不超过约 4,100；层数多的参数下更大，例如折叠元数 4、G=14 时约 5,850，这一项相应是 2^−103.6） | 2^−«ce32» |
| 钉值区分不了列表里的两个码字 | 引理 P，ℓ²·(n+列数)/\\|K\\| | 2^−«b_pin» |
| 多重集论证的挑战 γ、θ | 引理 3 的 E_γ、E_θ：(C·(n_φ−1)+2C)/\\|K\\|；各表已由钉值确定 | 2^−«b_gt» |
| 多重集论证的挑战 λ | E_λ：ℓ·ΣN·(5+n_b)·B/\\|K\\|，包含模式 n_b≤40 | 2^−«b_lam» |
| 多重集论证的挑战 z | E_z：ℓ²·Σ2N/\\|K\\| | 2^−«b_z» |
| 哈希碰撞与猜中（3.9 节的事件 C；对全部 Q 次查询，不是每次转录） | 4Q²/2^256 | Q=2^100 时 2^−54 |

（γ、θ 一行原先写的是“2^−150 以下”，与当时引理 3 里的上界 C²·n_φ/|K|≈2^−123 不符；现在引理 3 换了估计方法，这一行是按新的上界算的。审阅 G 指出，见 9.8 节。）

这张表是对本文用到的参数算的（每槽 4 个单元，层数不超过 14）；别的参数下同一个 η 组合的项数可以大得多，承诺阶段那一行要重算（3.9 节末尾有一个低于 100 比特的例子）。除最后一项外都是对一次转录而言。攻击者每重取一次转录就多一次机会，所以这里的 100 比特指约 2^100 次重取；q=«q_u» 那一档也是这个意义。把定理的两条（回答唯一、只增）写成一个界：对随机预言机做至多 Q 次查询的服务器，使某个被审计接受的摘要序列上出现两个不同的被接受回答、或一条已可见的记录消失的概率，不超过 Q 乘以表中除最后一项外各项里最大的一项（每次查询只属于一种，见 3.9 节），加上最后一项。3.9 节把这个过程写成了事件清单和命题。

**依据和缺口。**

- 第 3 节的引理 1 取 δ=θ_J<1−√ρ 时论证不变（它用的互相关一致性上界对 Johnson 界以内都成立），只是得到的 ĝ_i、t̂_{i,k} 不再是“唯一最近的码字”，而是这份转录指派的码字。引理 2 的证明用到两点：这些多项式之间的恒等式，以及各表的多项式 t̂_{i,k} 在取 ξ_i 之前就已确定。唯一解码时后一点是自动的；这里它由表钉值保证，于是各层的 ĝ_i 也在取 α_i 之前确定。对整条审计过的摘要，被接受的路径本身就在一致集合里，引理 1 已经给出读到的是指派的码字；引理 2 是为后缀审计准备的。
- 引理 1 后面的“跨期拼接”用到唯一解码。在唯一解码界以下，它由层钉值代替：沿用的层在新旧两份转录里指派的码字都必须在 z_i 处取值 y_i，由引理 P 是同一个。
- 互相关一致性到 Johnson 界的上界出自 BCH+25，q=«q_j» 这一档的每个数字都依赖它。我读了原文（2025 年 11 月 6 日的版本）并核对了式子，但要说明它在原文里的地位：直线情形的邻近间隙（定理 1.5）有完整证明；按幂次组合的相关一致性（定理 4.2）只有一段说明如何把证明推广过去；本文真正用到的互相关一致性（定理 4.6）在原文里只有六行左右的证明梗概，并指向 Haböck 的一份笔记。那份笔记在 BCH+25 的文献表里标的是“私人通信”，我原先据此写它“未公开”，这不对：它已经公开（ePrint 2025/2110，2025 年 11 月 17 日；GMW25 的文献表里有这个编号，审阅 G 指出）。我读了它：它证明的是两个函数的线性组合（直线）的互相关一致性，上界是 ℓ⁷/3·(ρ·|D|)²（ℓ=(m+½)/√ρ，m 是重数参数，邻近参数为 1−(1+1/(2m))·√ρ），即对 |D| 是二次的；证明自称是梗概（“outline”，依赖对 BCI+20 第 5 节各步的逐项检查）；多个函数按幂次组合的情形只有一句“可以类似地证明”；并预告以后会发布一份吸收 BCH+25 改进的更完整的版本。所以本文用的那个对 |D| 线性、带幂次组合的上界（BCH+25 定理 4.6），到我写这一段时仍然没有一份写全的公开证明。按那份笔记的二次上界重算：η_J=«eta»（m=128）、|D|=2^32 时，两个函数的一次组合的误差约 2^−«hab_line»，再乘以函数个数就更大，不够用；也就是说 q=«q_j» 这一档不能只靠那份笔记。若只接受它的二次上界（幂次组合现在有已发表的定理，见下；常数与这里估算的式子相同），可以改取重数参数 3，即 θ_J=1−(7/6)·√ρ：每次查询 «alt_bits» 比特，要 q=«alt_q»，承诺阶段误差在 |D|=2^32、m≤2^12 时约 2^−«alt_commit»；证明比 q=«q_j» 大约 «alt_more»%，比 q=«q_u» 小约 «alt_less»%。这一档没有实现和测量。推广到幂次组合这一步现在有已发表的定理，而且常数与上面那个估算用的是同一个式子：Bordage、Chiesa、Guan、Manzur（CCC 2026，LIPIcs 383，24:1–24:18；全文 ePrint 2025/2051）的引理 9.3 对单变量幂生成元 (1,x,…,x^d) 在任意 Reed–Solomon 码上证明互相关一致性直到 Johnson 界（γ≤1−(1+1/(2m))·√ρ），误差 (1/|F|)·((m+½)⁷/(3ρ^{3/2}))·d·n²；定理 9.2 把它推广到所有多项式生成元（误差按 s 个种子变量求和，d_i 是第 i 个变量上的最高次数）。我在 2026-12-04 经 Wayback 的 id_ 形式读到了全文的定义 9.1、引理 9.3 和定理 9.2（ePrint 直连返回 403）：式子里 d 就是幂次生成元的次数，对本文的组合即一次组合的函数个数减一（≤2^12），所以 2^−«alt_commit» 正是 BCGM 定义 9.1 在本文参数下的值，不再是"假设推广"的估算。原文同时给出反例族，说明 Johnson 界以外不行，这与本文不使用界外参数一致。另外，定理 1.5 里的整数参数是 ⌈√ρ/(2(1−√ρ−θ_J))⌉，定理 4.2、4.6 印出来的式子里没有这个 2；本文按后者（更保守）计算。原文同时证明了反方向的结果：在特征 2 的某些 Reed–Solomon 码上，到达或超过 Johnson 界的邻近间隙需要接近 n² 个例外点，所以本文不使用 Johnson 界以外的参数。q=«q_u» 那一档不依赖这些：唯一解码区的互相关一致性由第 3 节的引理 M 给出，那里只用到 2020 年已发表、有完整证明的相关一致性定理（BCI+20 定理 1.5）。
- 还有第三个选择，不依赖定理 4.6 的梗概：把挑战所在的扩域换成 256 比特（Goldilocks 上的度-4 扩域），用 BCGM 的引理 9.3 单独支撑 q=«q_j» 这一档。取重数参数 m=«bm»，每次查询 «alt2_bits» 比特（q=«q_j» 给出 «alt2_qbits» 比特），承诺阶段按引理 9.3 的公式（|K|=2^256、|D|=2^32、d≤2^12）误差约 2^−«alt2_commit»；我核对了公式，它在 |K|≈2^192、m=3 时给出正文引用的约 2^−100。这样这一档依赖的外部结果只剩已发表并有完整证明的引理 9.3 与 BCI+20 定理 1.5。代价是扩域元素从 24 字节变为 32 字节：折叠链各层的值、层钉值、FRI 叶子等 K 上的打开都大三分之一，证明相应变大。这个变体没有实现和测量，误差预算表的其余各行也要按新的列表大小重算（m=«bm» 时列表上界约 178，比现在小）。
- 对单一规模的批量 FRI、单个转录，同样的结论有已发表的证明可以对照：逐轮可靠性见 GMW25 定理 A.2，带指派的打开一致性见 ePrint 2026/1055 定理 4.9。本文的链在各层注入不同规模的表，并且跨期沿用，这一推广只有我自己的引理 1、2 和上面的论证；没有人把它写成“带指派的打开一致性”的形式并给出完整的幸运集、坏集和指派函数。
- 把后缀审计编译成非交互证明的那一步（同一段转录前缀在以后各期接上新的后缀，读者依赖审计者而不是自己核对审计路径），没有现成的定理可以直接引用。3.9 节给出了我写的论证：不用通用的状态恢复可靠性定理，而是对每一次随机预言机查询取并（命题 A 的归纳）。审阅 G 认为它的结构是对的，并指出了几处要补的地方（9.8 节）；补过之后的文字没有再被核对。
- 引理 P、它的推论、对后缀审计的攻击和层钉值的论证是我写的，没有人类专家审阅过。

所以 q=«q_j» 这一档比 q=«q_u» 那一档多依赖：BCH+25 的互相关一致性上界（没有写全的公开证明，见上面“依据和缺口”），引理 P，以及层钉值的论证。下面两档的数字都给出；别的章节里的数字除特别说明外仍是 q=«q_u»。

**表钉值的攻击实验。** `foldlog ambiguity Q RUNS SEED MODE [CAP]`，攻击者与 3.5 节相同：提交一个约一半位置取自 A、一半取自 B 的字，反复重取转录。MODE=nopins 时证明者和验证者都不使用任何钉值，即加入钉值之前的协议。

«ta»

（这张表是在 3.8 节的改动之前、合并证明和链审计各自取位置的协议上测的。位置共用之后，表里 pinA、pinB 这两个攻击者按它们的做法不可能成功，表里的“0 次伪造”在现在的协议下不再说明什么；现在的协议下最强的已知攻击者和它的实测见 3.8 节，代价约 ρ^−q。）

“伪造成功”指转移被接受、受害者此前可见的条目在新摘要下被证明为不存在、而别的标签不受影响。关掉钉值时攻击和以前一样成功。打开钉值后：攻击者公布 A 的钉值，则合并证明仍可能通过，但以 B 建的折叠链带着 A 的钉值不是低次的；公布 B 的钉值，则合并证明过不了。q 只有 2、3 时折叠链的审计仍会被碰运气通过（«smalltxt»），在这些运行里，这样得到的摘要下受害者的查询都是被拒绝，而不是得到“不存在”的回答：碰运气通过的是审计的那几条路径，受害者自己的路径还要再碰对一次。默认测试（`foldlog`）还检查：改动被重写的表的钉值、未重写的表的钉值、去掉钉值，审计者都拒绝；摘要里任何一层的表钉值或层钉值被改，审计者和读者都拒绝；沿用层的层钉值与旧摘要不同，拒绝；批表的钉值被改，合并证明被拒绝；跳跃证明里匹配位的钉值被改或去掉，拒绝；服务器公布错误的钉值并用它生成全部证明，合并证明和链审计都被拒绝。两个独立的 Python 验证器按上面的描述实现了带两种钉值的查询验证，与 Rust 验证器在全部导出的证明上结论一致（第 9 节）。

**实测，q=«q_j»。** （这一小节是 3.8 节的改动之前的数字；现在的数字见 3.8 节。）标签账本，同 8.4 节的各次运行（`run_final.sh`）。中间一列是只有表钉值、每次整链审计的协议（`run_ledger_jbr.sh`），最后是现在的协议：

«tl»

各次运行的全部期与审计者独立算出的摘要相同、查询全部正确：«led_ok»。冲刷证明约为 q=«q_u» 时的 «ratio_fb»%。查询证明不变（只多出摘要里的钉值）。冲刷不频繁时，层钉值与整链审计几乎没有差别，因为每次冲刷本来就重写到接近顶层；冲刷频繁的一档有差别。按 8.4 节同样的算法（全天的标签流加冲刷次数乘以稳态下最大的实测冲刷证明），与 Forget-me-not 持平的冲刷间隔从约 «mstar_u» 万次更新降到约 «mstar_f» 万次。最后一行整个窗口只冲刷一次，是从空索引开始的第一次冲刷，证明比稳态小，不代表稳态。

折叠路径字典的每期证明（同一段 WhatsApp 日志的 «tn» 期，`foldlog catchup 0 0 Q 7 3 TRACE 216`）：

«tt»

同期 Forget-me-not 的中位数是 «fmed» KB。全部转移通过验证：«tok»。每期都出证明时，层钉值让后缀审计重新可用，链的部分比整链审计小。

"""
lk = 192 - 2e-10; tau = per; lj = int((tau - rho) / (tau * tau - rho)); ell = 10.0; logC = 32.2; logSN = 30.2; Lf = 22
b_pin = lk - (2 * ell + 29); b_gt = lk - (logC + log2((Lf - 1) + 2)); b_lam = lk - (ell + logSN + log2((5 + 40) * 4)); b_z = lk - (2 * ell + logSN + 1)
hm = eta / 2; hl = (hm + .5) / sqrt(rho); hab_line = lk - (7 * log2(hl) - log2(3) + 2 * 29)
am = 3; aper = (1 + 1 / (2 * am)) * sqrt(rho); alt_bits = -log2(aper); alt_q = ceil(100 / alt_bits); al = (am + .5) / sqrt(rho); alt_commit = lk - (7 * log2(al) - log2(3) + 2 * 29 + 12)
bm = 97; alt2_per = sqrt(rho) * (1 + 1 / (2 * bm)); alt2_bits = -log2(alt2_per); alt2_commit = 256 - (7 * log2((bm + .5) / sqrt(rho)) - log2(3) + 2 * 29 + 12)
fills = {"q_u": str(q_u), "q_j": str(q_j), "eta": str(eta), "lj": str(lj), "b_pin": "%.0f" % b_pin, "b_gt": "%.0f" % b_gt, "b_lam": "%.0f" % b_lam, "b_z": "%.0f" % b_z, "hab_line": "%.0f" % hab_line, "alt_bits": "%.3f" % alt_bits, "alt_q": str(alt_q), "alt_commit": "%.0f" % alt_commit, "bm": str(bm), "alt2_bits": "%.3f" % alt2_bits, "alt2_qbits": "%.1f" % (q_j * alt2_bits), "alt2_commit": "%.0f" % alt2_commit, "alt_more": "%.0f" % (100 * (alt_q / q_j - 1)), "alt_less": "%.0f" % (100 * (1 - alt_q / q_u)), "ce25": "%.0f" % -commit_err(25, 12), "ce32": "%.0f" % -commit_err(32, 12), "bits": "%.3f" % bits, "qbits": "%.1f" % (q_j * bits), "ubits": "%.3f" % -log2((1 + rho) / 2),
         "tc": "\n".join(tc), "ta": "\n".join(ta), "tl": "\n".join(tl), "tt": "\n".join(tt), "lpbtxt": lpbtxt, "smalltxt": smalltxt, "led_ok": "是" if led_ok else "**否**", "ratio_fb": "%.0f" % (100 * ratio_fb),
         "mstar_u": "%.0f" % (mstar_u / 1e4), "mstar_f": "%.0f" % (mstar_f / 1e4), "tn": str(Fn["n"]), "fmed": "%.1f" % (fmed / 1e3), "tok": Fn["ok"]}
text = TEXT
for k, v in fills.items(): text = text.replace("«%s»" % k, v)
assert "«" not in text, "unfilled placeholder: " + text[text.index("«"):text.index("«") + 30]
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--PIN-->\n" + text + "<!--/PIN-->\n\n"
if "<!--/PIN-->" in s: s = re.sub(r"<!--PIN-->.*?<!--/PIN-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "## 4. 实验"; assert s.count(anchor) == 1
    s = s.replace(anchor, block + anchor)
open(p, "w").write(s); print("\n".join(tc)); print(); print("\n".join(tl)); print(); print("\n".join(tt))
