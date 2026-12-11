import json, re, sys, os
root = sys.argv[1]; R = root + "/research/foldlog/results/"
def L(f):
    p = R + f
    if not os.path.exists(p) or os.path.getsize(p) == 0: return None
    return json.loads(open(p).read())
runs = [("catchup_n1048576_k4096_q121.json", "256 期，每期 4,096 次更新"), ("trace_feb2026_216epochs_q121.json", "216 期，WhatsApp 日志的每期更新数（约 9,300）"), ("catchup_n1474560_k512_q121.json", "2,880 期，每期 512 次更新")]
tab = ["| 配置 | 跳过的期数 | 跳跃证明数 | 涉及的表数 | 追赶下载量 | 逐期审计的总量 | 倍数 | 理想化 Merkle 只增证明总量 | 追赶验证时间 |", "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
att = []
for f, name in runs:
    d = L(f)
    if not d: continue
    for c in d["catchups"]:
        tab.append("| %s | %s | %d | %d | %.1f MB | %.1f MB | %.1f | %.1f MB | %.2f s |" % (name, f"{c['epochs_skipped']:,}", c["spans"], c["tables_in_proofs"], c["catchup_bytes"] / 1e6, c["per_epoch_audit_bytes"] / 1e6,
                   c["per_epoch_audit_bytes"] / c["catchup_bytes"], c["merkle_append_only_bytes"] / 1e6, c["catchup_verify_ms"] / 1e3))
    att.append((name, d))
ok = all(d["all_spans_and_audits_verify"] and not d["attack_entry_removed_accepted"] and not d["attack_removed_and_forged_match_accepted"] and not d["attack_direction_swapped_accepted"]
         and not d["attack_backdated_new_entry_accepted"] and d["proof_mutations_accepted"] == 0 and d["unmodified_proof_still_accepted"] for _, d in att)
muts = sum(d["proof_mutations"] for _, d in att)
dd = L("catchup_n1474560_k512_q121.json")
if dd:
    top2 = sorted(dd["catchups"], key=lambda c: -c["epochs_skipped"])[:2]
    DAY = "本文跳过 %s 期和 %s 期实测 %.1f MB 和 %.1f MB（后者的端点不对齐，要多几份证明；负载是每期 512 次更新的合成负载，真实更新量下表更大、路径更长，估计多 10%%–20%%，没有实测），约为它的三分之一，但保证更弱（只约束两端）。跳过的期数少于约 1,000 期（约 8 小时）时它更小。" % (
        f"{top2[0]['epochs_skipped']:,}", f"{top2[1]['epochs_skipped']:,}", top2[0]["catchup_bytes"] / 1e6, top2[1]["catchup_bytes"] / 1e6)
else:
    DAY = "本文在一天的尺度上没有实测；按每份约 2 MB、至多 2⌈log₂E⌉ 份估计约 30–50 MB。"
text = """### 3.6 跨期跳跃证明

逐期审计每期约 2 MB，离线 E 期的验证者要补 E 份。跳跃证明让它只验证 O(log E) 份，代价是保证变弱（见下）。

**对象。** 对齐的二进区间 (s, s+2^K]，s 是 2^K 的倍数。验证者检查这一点，未对齐的区间一律拒绝（下面的相遇引理需要对齐；这项检查是独立审阅之后补上的，见第 9 节）。服务器为每个这样的区间发布一份证明，所有验证者共用，可以缓存；每期平均新增两份。 带证明的跳跃限于 K≤40（期号范围的约束用 K 个比特列，验证者拒绝更大的 K；2^40 期按每期 30 秒是三千多万年，这不是实际的限制）。两端在第 t 层及以下都没有表时，跳跃不带证明，验证者只比较两个摘要的表根和钉值，这时对 K 没有限制。带证明的跳跃在抽查询位置之前吸收它的陈述（两端摘要的全部字段，见 3.8 节），所以一份证明只对一对确定的摘要成立。

**命题。** 给定第 s 期和第 s+2^K 期的摘要和一个层号 t：

1. t 以上各层的表根在两个摘要里相同；
2. 包含：旧摘要 t 及以下各层的每个占用单元（连同全部地址分量和载荷），都出现在新摘要 t 及以下各层的占用单元里，重数也对得上；
3. 期号：新摘要这些层里其余的占用单元，期号都落在 (s, s+2^K] 内。

**证明方式。** 沿用合并论证，把“多重集相等”换成“包含”。新表的每个单元多三类列：匹配位 m、新增位 u、K 个比特 b_i，它们在取 γ、θ 之前承诺。约束是：m 与各 b_i 为布尔；w·(θ−φ)=m·occ；u=occ·(1−m)；u·(Σ2^i·b_i −(期号−s−1))=0。最后比较 Σ_旧 occ/(θ−φ) 与 Σ_新 m·occ/(θ−φ)。两边都是 θ 的有理函数，且在取 θ 之前已确定，所以相等推出：每个旧单元向量在新表的匹配单元里出现同样多次。其余论证（商多项式、域外求值、低次检验）与合并证明相同。

**推出的性质。** 设两端摘要良好（3.1 节）。与定理的证明相同，旧摘要里对标签 ℓ 可见的单元，其向量出现在新表的某个单元里，该单元必在 ℓ 的槽中且通过可见性判定。于是 Vis_s(ℓ) ⊆ Vis_{s+2^K}(ℓ)。反过来，新摘要里期号 ≤ s 的可见单元不可能是“新增”的（新增单元期号大于 s），所以它等于某个旧单元，旧单元对 ℓ 可见。合起来：**新摘要里对 ℓ 可见的条目，分成与旧摘要匹配上的那些，它们恰好是 Vis_s(ℓ)，以及其余的，它们的期号都在 (s, s+2^K] 内。** 若旧摘要里的期号都不超过 s，这就是“Vis_{s+2^K}(ℓ) 中期号 ≤ s 的条目恰好是 Vis_s(ℓ)”。跳跃证明本身不证明旧摘要里的期号不超过 s；读者读旧摘要时会拒绝期号超过摘要期号的条目（第 2 节的查询验证），逐期审计过的摘要则由批表的期号常数保证这一点。沿一串首尾相接的区间归纳，对路径两端同样成立。

**追赶路径。** 从第 s 期到第 t 期：每一步取当前位置能走的最大对齐二进步长。步数不超过 2⌈log₂(t−s+1)⌉。验证者验证路径上每个区间的跳跃证明，再对终点摘要做一次完整的链审计（q 条折叠路径）。

**相遇引理。** 设所有者沿 s→t 的路径追赶，r 落在她的某一步 (u, v] 内。则任何从 r 出发、终点不早于 v 的追赶路径都经过 v；中途在 (u, v] 内停下再继续也一样。
*证明。* 对齐的二进区间两两要么嵌套要么不交。从 (u, v) 内部一点 c 出发的一步是对齐区间 (c, c+2^j]，它与 (u, v] 相交且起点在其内部，所以只能被 (u, v] 包含，终点不超过 v。路径严格前进又越不过 v，所以恰好经过 v。∎
（另用程序对 0…96 内全部约 600 万组 (s, r, t, 终点) 做了穷举，全部成立。`python3 check_paths.py 96`）

**没有审计者时得到的保证。** 设所有人看到同一串摘要。读者在第 r 期从一个自己做过链审计的摘要里读到标签 ℓ 的条目 e。如果此后读者验证了从 r 出发到不早于 v 的追赶路径，所有者验证了自己从 s 到 t 的追赶路径（v 是她包含 r 的那一步的终点），那么 e 出现在所有者第 t 期的查询结果里，期号不变。也就是说：服务器给读者看过的任何一把密钥，只要双方之后都回来过一次，所有者就一定看得到。这与 Ghosh 和 Chase 的“弱一致性”（ePrint 2024/796）是同一类保证，那里也用了对数个检查点和检查点相交的引理；不同之处是那里读者要在每个检查点为每个联系人重新查询，这里的跳跃证明与联系人数、更新数都无关，并且不是为某个客户端单独生成的。

**它不能代替逐期审计。** 跳跃证明只约束区间的两个端点。服务器在区间内部某一期加入一条记录、又在区间结束前删掉，跳跃证明看不出来；要发现它，得有人验证过一条经过那一期的路径（上面的保证里，这个人是读者自己）。区间内新增条目的期号也只被限制在区间内，不像逐期审计那样精确到期。

**实测**（码率 1/8，q=121，32 线程；“追赶下载量”包含路径上各跳跃证明、各途经摘要和终点的完整链审计）：

""" + "\n".join(tab) + """

- 追赶量随跳过的期数对数增长，逐期审计线性增长。
- 每份跳跃证明里每张表约 0.4–0.55 MB，比合并证明里的每张表（约 0.3 MB）大，因为多了匹配位和期号比特列。三组配置的每期更新数相差 18 倍，每份跳跃证明的大小相近，所以追赶量基本只取决于跳过的期数。
- 与 Forget-me-not 的逐期审计比较要用真实的更新量：它在 WhatsApp 日志上每期中位数 38 KB，一天（2,880 期）约 116–121 MB。DAY_SENTENCE
- 攻击测试（每个配置各一组）：后一摘要缺一条前一摘要里可见的记录、同时把另一个新单元标成它的匹配、交换两端、把区间内新增的记录期号改到区间之前，以及对证明做 %d 处单元素变异——%s。
""" % (muts, "全部被拒绝，未改动的证明仍被接受" if ok else "**有被接受的情况，见结果文件**")
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
text = text.replace("DAY_SENTENCE", DAY)
block = "<!--SKIP-->\n" + text + "<!--/SKIP-->\n\n"
if "<!--/SKIP-->" in s: s = re.sub(r"<!--SKIP-->.*?<!--/SKIP-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "**非交互化。**"; assert s.count(anchor) == 1
    s = s.replace(anchor, block + anchor)
open(p, "w").write(s); print("\n".join(tab)); print("attacks ok:", ok, "mutations:", muts)
