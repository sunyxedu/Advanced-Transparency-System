import json, sys
import os as _os; sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from scale_model import probe_bytes as _pb
pm34 = _pb(34)['total'] / 1e3
root = sys.argv[1]; R = root + "/research/foldlog/results/"
c = json.load(open(R + "compare_fmn.json")); se = c["same_epochs"]
import csv, glob
_fm = list(csv.DictReader(open(root + "/tmp/forget-me-not-2026/kt_compare_feb_verify.csv"))); _fmb = [float(r["our_proof_kb"]) * 1000 for r in _fm]
_st = json.load(open(R + "ledger_stream_tb40.json")); _stream = sum(b[1] + b[2] for b in _st["series"])
_all = [json.load(open(f)) for f in glob.glob(R + "ledger_feb2026_*_q121.json")]
_runs = sorted((d for d in _all if d["tb"] == 40), key=lambda d: d["m"]); _big = _runs[-1]
_r36 = next((d for d in _all if d["tb"] == 36), None)
led_ratio36 = ((sum(x[1] for x in _r36["series"]) + sum(x["multiproof_bytes"] + x["digest_bytes"] for x in _r36["flushes"])) / sum(_fmb[:_r36["epochs"]])) if _r36 else float("nan")
_fl = [x["multiproof_bytes"] + x["digest_bytes"] for x in _big["flushes"]]; _maxfl = max(x["multiproof_bytes"] + x["digest_bytes"] for d in _runs for x in d["flushes"])
led_stream = _stream / 1e6; led_fmn = sum(_fmb) / 1e6; led_akd = sum(float(r["whatsapp_proof_kb"]) for r in _fm) / 1e6; led_m = _big["m"] / 1e4
led_ratio = (sum(x[1] for x in _big["series"]) + sum(_fl)) / sum(_fmb[:_big["epochs"]]); led_mstar = _st["updates"] * _maxfl / (sum(_fmb) - _stream) / 1e4
led_lookup = _big["lookup_mean_bytes"] / 1e3; led_store = _big["storage_bytes_per_entry"] / 1e3
def _one(q):
    d = json.load(open(R + "ledgerv4_feb2026_450ep_m3900000_tb40_q%d.json" % q)); x = d["flushes"][0]
    return (sum(r[1] for r in d["series"]) + x["multiproof_bytes"] + x["digest_bytes"]) / sum(_fmb[:d["epochs"]])
r39u = _one(121)
_f39 = json.load(open(R + "ledgerf_feb2026_450ep_m3900000_tb40_q67.json")); r39f = (sum(r[1] for r in _f39["series"]) + _f39["flushes"][0]["multiproof_bytes"] + _f39["flushes"][0]["digest_bytes"]) / sum(_fmb[:_f39["epochs"]])
# Johnson-regime runs (q = 67, pins, full chain audits)
def _ratio(d): return (sum(x[1] for x in d["series"]) + sum(x["multiproof_bytes"] + x["digest_bytes"] for x in d["flushes"])) / sum(_fmb[:d["epochs"]])
_j = [json.load(open(f)) for f in glob.glob(R + "ledgerf_feb2026_*_q67.json")]
_j40 = max((d for d in _j if d["tb"] == 40 and len(d["flushes"]) > 1), key=lambda d: d["m"]); _j36 = next(d for d in _j if d["tb"] == 36)
jr40 = _ratio(_j40); jr36 = _ratio(_j36); jfl = max(x["multiproof_bytes"] for d in _j for x in d["flushes"]) / 1e6
_tj = json.load(open(R + "tracef_feb2026_216epochs_q67.json")); import statistics as _stat
jep = _stat.median(b[1] for b in _tj["series"]) / 1e6; jfm = jep * 1e6 / _stat.median(_fmb[:len(_tj["series"])])
# layout with merged commitments and shared query positions (section 3.8)
def _lg(c): return json.loads(open(R + "ledgerg_feb2026_%s_q67.json" % c).read().strip().splitlines()[-1])
def _lf(c): return json.loads(open(R + "ledgerf_feb2026_%s_q67.json" % c).read().strip().splitlines()[-1])
_cs = ["216ep_m250000_tb40", "216ep_m980000_tb40", "450ep_m1900000_tb40", "450ep_m1900000_tb36", "450ep_m3900000_tb40"]
_cuts = [1 - sum(x["multiproof_bytes"] for x in _lg(c)["flushes"]) / sum(x["multiproof_bytes"] for x in _lf(c)["flushes"]) for c in _cs]
g_cut_lo, g_cut_hi = 100 * min(_cuts), 100 * max(_cuts); g_before, g_after = _ratio(_lf(_cs[2])), _ratio(_lg(_cs[2])); g_980, g_250 = _ratio(_lg(_cs[1])), _ratio(_lg(_cs[0]))
_tg = json.loads(open(R + "traceg_feb2026_216epochs_q67.json").read().strip().splitlines()[-1]); gep = _stat.median(b[1] for b in _tg["series"]) / 1e6
import re as _re
def _lgu(c): return json.loads(open(R + "ledgerg_feb2026_%s_q121.json" % c).read().strip().splitlines()[-1])
u_19, u_98, u_36 = _ratio(_lgu("450ep_m1900000_tb40")), _ratio(_lgu("216ep_m980000_tb40")), _ratio(_lgu("450ep_m1900000_tb36"))
aud_n = _re.search(r"independent auditor agrees with the Rust verifiers on accept/reject for (\d+) of (\d+)", open(R + "final_checks.txt").read()).group(2)
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
i = s.index("2026-11-30"); j = s.index("## 1. 要解决的问题")
# ---- current layout (section 3.8): per-epoch proofs of the dictionary and totals of the ledger, both parameter tiers
def _tr(f): return json.loads(open(R + f).read().strip().splitlines()[-1])
_tu, _tq = _tr("traceg_feb2026_216epochs_q121.json"), _tr("traceg_feb2026_216epochs_q67.json"); _fmed = _stat.median(_fmb[:len(_tu["series"])])
def _med(t, k): return _stat.median(b[k] for b in t["series"])
tu_p, tu_m, tq_p, tq_m = _med(_tu, 1) / 1e6, _med(_tu, 2) / 1e6, _med(_tq, 1) / 1e6, _med(_tq, 2) / 1e6
def _plain(d): return (sum(x[1] for x in d["series"]) + sum(x["merge_bytes"] + x["chain_audit_bytes"] + x["digest_bytes"] for x in d["flushes"])) / sum(_fmb[:d["epochs"]])
_c19, _c98, _c36, _c39, _c25 = "450ep_m1900000_tb40", "216ep_m980000_tb40", "450ep_m1900000_tb36", "450ep_m3900000_tb40", "216ep_m250000_tb40"
rq = {k: _ratio(_lg(c)) for k, c in (("19", _c19), ("98", _c98), ("36", _c36), ("39", _c39), ("25", _c25))}
ru = {k: _ratio(_lgu(c)) for k, c in (("19", _c19), ("98", _c98), ("36", _c36), ("39", _c39))}
rq_plain, ru_plain = _plain(_lg(_c19)), _plain(_lgu(_c19))
look_meas = _lg(_c19)["lookup_mean_bytes"] / 1e3; flq = max(x["multiproof_bytes"] for c in (_c19, _c98, _c36, _c39, _c25) for x in _lg(c)["flushes"]) / 1e6; flu = max(x["multiproof_bytes"] for c in (_c19, _c98, _c36, _c39) for x in _lgu(c)["flushes"]) / 1e6
_chk = open(R + "final_checks.txt").read()
# reviews F, G, H, I are reported only once their records exist
_f = _os.path.exists(root + "/research/foldlog/docgen/review_f.md"); _g = _os.path.exists(root + "/research/foldlog/docgen/review_g.md")
_h = _os.path.exists(root + "/research/foldlog/docgen/review_h.md"); _i = _os.path.exists(root + "/research/foldlog/docgen/review_i.md")
rv_n = "九" if _h and _i else ("七" if _f and _g else ("六" if _f or _g else "五"))
rv_line = ("九轮模型对抗审阅（第 9 节，A–I）" if _h and _i else "七轮模型对抗审阅（第 9 节，A–G）" if _f and _g else "已完成的六轮模型对抗审阅（第 9 节，A–E 和 G）" if _g else "已完成的五轮模型对抗审阅（第 9 节，A–E）")
rv_last = "审阅 H 之后改的是文字（8.3、8.5：三处“服务器做不到什么”说得太满、监控规则、不可用的两种来源），审阅 I 之后改的是协议（每份证明吸收完整陈述）和几处参数与编码检查；两者的第二遍复核都已返回并处理完。H 的第二遍之后又改了文字（所有者监控规则、实验条款、伪造封口的放法），I 的第二遍（J）之后改了代码（纯字典的容量拒绝路径改为先只数槽、不再先建批表；账本冲刷被拒绝后的重试计数）；这最后一批修改没有人审过。"
rv_hi = """  - 其中核对标签账本证明的一轮（审阅 H，9.10 节）重新推导了 8.3 节的引理 A、B、W、排序引理和定理 L1、L2，并用自己的定义模型做枚举，没有找到反例；它找到四处错的陈述和四处没有写出来的步骤，都已改。三处错的陈述都是“服务器做不到什么”说得太满：打不开的位置可以不惊动查最新值的读者（服务器同时出示一条伪造的条目），且阻断是永久的；索引里一行错的可以让一个标签连过去的状态都读不出来；伪造的封口可以完全不可见。它说补上那几处写法之后，这些定理作为可靠性陈述一位仔细的人类审稿人可以接受（以 3.9 节的命题 A、B 为前提）。
  - 审阅 I（9.11 节）看的是审阅 F 之后的代码改动和从没被看过的独立 Python 账本审计者：没有找到让 Rust 验证者接受错误陈述的输入，但发现摘要里有几个字段没有任何检查读它们（同一份证明对取值不同的摘要也通过，我的 Python 审计者自带的检查在它的例子上就是失败的）；为此改了一处协议：每份证明在取查询位置之前吸收它的完整陈述。它还发现桶位数放行到审计者装不下、Python 查询验证器的参数检查缺 q、标签解码器可以预留 64 倍内存、几处未捕获的异常、两份 Python 工具对摘要的写法不一致，以及字典在地址填满时的断言失败。
"""
rv_g = "  - 其中核对证明的那一轮（审阅 G，9.8 节，前后四遍）对照被引论文逐步核对了第 3 节：引理 M、引理 1–3 和定理的推导里没有找到错误的步骤。它的判断是：唯一解码那一档的各条引理、3.8 节的论断和 3.9 节的三个命题作为陈述可以当作已证明；那一档的非交互界是论文正文详略的证明（只含转移的序列、固定的一组参数）；q=67 那一档的论证没有再找到漏洞，但以一条没有写全公开证明的定理为条件。它前三遍指出：3.9 节的前提按字面不成立；两处数字算错；我新写的一条陈述在含冲刷的序列上是错的（有反例）；查询链的转录没有绑定层号，同一次取挑战的查询可以对应两种格式（有例子；已改协议）；一句关于小域测试的话不对；若干处没有写全。第四遍只核对那处协议改动和重写的部分：改动是对的，另指出一句不影响上界的错话。它最后的判断是，对 q≥121 那一档，写出来的非交互界的论证里没有再找到缺口。这些都已改正；前三遍每一遍都在上一遍之后的修改里找出了实质问题，所以这个判断只说明一位模型审阅者四遍之后的状态。\n  - 看最后一轮代码改动的那一轮（审阅 F，9.7 节）指出：独立的 Python 审计器当时会拒绝诚实的空期转移；参数取非法值时验证者会中止；我写的“一次转移只有一种编码”不成立；我的两个攻击实验量的不是最强的攻击者。前两项已修；后两项改正了说法，并按它的描述实现了更强的攻击者，它在现在的协议下以约 ρ^−q 次尝试伪造成功，与已知最好的攻击同量级。\n" if _g else ""
n_span = _re.search(r"independent verifier of skip proofs agrees with the Rust verifier on (\d+) of (\d+)", _chk).group(2)
n_led = _re.search(r"independent ledger auditor: (\d+) epoch messages \((\d+) with a flush\) and (\d+) tampered", _chk); n_ledm = int(n_led.group(1)) + int(n_led.group(3))
head = f"""2026-11-30 起，2026-12-03 更新。状态：有可运行原型、攻击实验、写出的安全性论证和按规范独立重写的全套验证器。**论证和代码没有经过任何人类专家审阅；做过{rv_n}轮模型对抗审阅（第 9 节），它们找出了问题但不构成安全性保证。SOTA 没有确立，本文不宣称目标达成。** 先读这几条：

- **结论。** 在“只用标准哈希、只作黑盒使用、用户不持密钥”的设定下，这里有两个新构造。折叠路径字典（第 2–4 节）：每期一份简洁审计证明，大小与本期更新数无关（实测中位数 {tu_m:.2f} MB，q=67 时 {tq_m:.2f} MB）。标签账本（第 8 节）：每期一份约 30–36 KB 的短标签流，加上定期的一份冲刷证明。在 WhatsApp 的真实更新量上，前者的每期审计是 Forget-me-not Trees（ePrint 2026/1276）的 {tq_m * 1e6 / _fmed:.0f}–{tu_m * 1e6 / _fmed:.0f} 倍；后者与它同一量级（同一段日志上实测是它的 {min(rq["19"], ru["19"]):.2f}–{max(rq["25"], ru["98"]):.2f} 倍，随冲刷间隔和参数档而定，见下），查询证明不随时间增长，存储是线性的。两者都只测到约 400 万条，WhatsApp 是 10^11 条。第 10 节记录一个还在设计阶段的扩展：对标签范围或前缀的查询给出“没有漏”的证明。当天写的第一版方案被我自己查出三个漏洞（三轮模型审阅和小模型检查都没有发现）；换过的设计被两位模型审阅者各看过一遍，每一遍都找到一个攻击，已改；之后写出的证明草稿被另外两位各看了一部分，找到一条按字面是错的陈述和一处算错的界，已改，改过之后没有再审；没有实现和测量。
- **两档参数（码率 1/8）。** (a) q≥121：唯一解码，第 3 节的论证只用到这一档；关于码的邻近性，它引用的外部结果只有一条已发表并有完整证明的定理（BCI+20 的相关一致性，经引理 M 使用）；此外用到的是 Schwartz–Zippel 引理和随机预言机模型里 Merkle 承诺的绑定性；其余是本文写出的引理（引理 M、1、2、3 和 3.9 节的三个命题）。(b) q=67：每张表、每个只用一次的承诺和折叠链的每一层在承诺之后各取一个域外点，把承诺在该点的取值记进摘要或证明（3.7 节）。域外取值是 DEEP-FRI 的已知技术；这里新的是把它放进摘要，让跨多个证明、跨多期共用的承诺只对应一个码字，以及说明没有它时后缀审计可以被攻破的那个攻击。这一档证明小约四成，但它依赖 Johnson 界以内对定义域大小线性的互相关一致性上界（BCH+25 定理 4.6），而这个上界到现在没有写全的公开证明：原文只有梗概，已公开的那份笔记（ePrint 2025/2110）给的是更弱的二次上界，按它要取 q=79（3.7 节）。早先表里的 q=34 在没有钉值时是不安全的：3.5 节的歧义攻击约 2^29 次尝试就能让一条已可见的记录消失而审计全部通过。
- **折叠路径字典的实测位置**（Forget-me-not 作者公开的 WhatsApp 日志，216 期，每期约 1 万次操作；现在的证明格式，3.8 节）。每期审计证明的中位数：q=121 时 {tu_p:.2f} MB（多路径编码后 {tu_m:.2f} MB），q=67 时 {tq_p:.2f} MB（{tq_m:.2f} MB）；Forget-me-not {_fmed / 1e3:.1f} KB，AKD 16.7 MB。所以在今天的更新量上它比 Forget-me-not 大一个数量级以上，只有在一个审计间隔里有几十万次以上更新时才更小。查询证明 6.9 KB（约 200 万条）。跳跃证明（3.6 节）让离线 E 期的验证者只下载 O(log E) 份证明，保证比逐期审计弱。
- **标签账本的实测位置**（同一份日志；现在的证明格式；合计 = 标签流 + 冲刷证明，÷ Forget-me-not 同期的审计量；冲刷证明按多路径编码计，不做这种编码时各数字高 0.03–0.2）。审计者每期下载本期更新的 40 比特短标签的有序表（这部分和 Forget-me-not 的压缩过滤器是同一类东西，不是新的），服务器定期用一份简洁证明把这些标签并入折叠路径索引（这部分是新的）。

  | 冲刷间隔 | 标签比特 | q=121 | q=67 |
  | --- | --- | --- | --- |
  | 每 25 万次更新 | 40 | — | {rq["25"]:.2f} |
  | 每 98 万次更新 | 40 | {ru["98"]:.2f} | {rq["98"]:.2f} |
  | 每 190 万次更新 | 40 | {ru["19"]:.2f} | {rq["19"]:.2f} |
  | 每 190 万次更新 | 36 | {ru["36"]:.2f} | {rq["36"]:.2f} |
  | 390 万次，只冲刷一次（从空索引开始） | 40 | {ru["39"]:.2f} | {rq["39"]:.2f} |

  读法：冲刷间隔够大时与 Forget-me-not 持平或略小，间隔小时更大；这是同一量级，不是数量级的改进。36 比特的标签只适用于几亿条以内的规模（地址要比标签短，8.4 节），按 WhatsApp 的总量应看 40 比特各行。各次运行里最大的一份冲刷证明：q=121 时 {flu:.2f} MB，q=67 时 {flq:.2f} MB。最新值查询实测 {look_meas:.1f} KB，但那时索引的低层还空着；各层都有表时同规模按公式约 10.5 KB，推到 Forget-me-not 测量所用的 2^34 条约 {pm34:.0f} KB（它在那个规模上成员证明 25–50 KB、查最新值几百 KB；AKD 一类约 6 KB，比本文小）。一个标签有 u 条时查最新值要 2⌈log₂(u/c+1)⌉ 次探测。审计者每期的计算比 Forget-me-not 重约一个数量级；服务器出一份冲刷证明要几十秒到几分钟。
- **安全性证据的状态。**
  - 我自己先后查出五个安全问题（q=34 的参数；合并论证漏了次数的精确界；Rust 查询验证器不拒绝非规范编码；账本索引单元只存标签高位；封口规则在乱序伪造下两种读法不一致），都已修正并各有攻击测试。它们都是在“攻击测试全部通过”之后才发现的。
  - {rv_line}没有在 Rust 的验证者里找到让它接受错误陈述的办法，但找出了一批别的问题，都已修正：回答次序未被承诺；Python 验证器两次接受错误或有歧义的回答（字段长度、十六进制里的空白）；q=67 的误差预算有一项不成立；没有更新的一期被所有审计者拒绝；诚实的服务器会卡死在一次空冲刷上；若干编码不唯一和参数不检查的地方。
{rv_g}{rv_hi}  - Rust 原型里的每一条验证路径（两种查询、转移、冲刷、账本审计者、跳跃证明、整链审计）现在都有一份只按文字规范写的 Python 实现，与 Rust 在 {aud_n}+{n_span}+{n_ledm} 份证明和逐项改动的变体上结论逐一相同（9.6 节）。
  - 没有确立的：没有人类专家看过证明或代码；q=67 那一档的默认配置依赖一条没有写全公开证明的定理（3.7 节新列的第三个选项用 256 比特扩域把这条依赖换成已发表的 BCGM 引理 9.3，代价是 K 上的打开大三分之一，未实现和测量）；查询的 O(log²N) 个哈希高于已知下界，我认为在这个框架里去不掉（第 7 节）；规模差五个数量级，大规模上需要的外存证明者和并发压实都没有实现；{rv_last}
- **与 Merkle² 相比（5.5 节）不是全面的改进。** 存储少一个 log 因子，查询和监控同阶；审计更大（Merkle² 每期 O(log n) 个哈希，实测 654 字节），服务器计算更重。换来的是不要求用户长期持有签名密钥。
- **对非黑盒路线。** 用代数哈希（Poseidon2）建树再用 STARK 证明更新，证明者、审计、查询三项都比折叠路径字典好；本文的优势只在“字典必须用标准哈希且只作黑盒使用”的前提下成立（比把 Keccak 放进电路快约 30–200 倍）。5.1 节引用的不可能性结果说明这个前提下通用的简洁论证不存在，所以需要本文这种让被证明的关系里不出现哈希的做法。

"""

s = s[:i] + head + s[j:]
open(p, "w").write(s); print("header updated")
