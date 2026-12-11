"""Section 9 of the write-up: record of the independent adversarial reviews (findings, fixes, what the reviews do not establish).
The numbers come from the review experiments in results/final_checks.txt."""
import re, sys
root = sys.argv[1]; R = root + "/research/foldlog/results/"
chk = open(R + "final_checks.txt").read().splitlines()
def find(pat):
    for ln in chk:
        m = re.search(pat, ln)
        if m: return m
    raise SystemExit("missing in final_checks.txt: " + pat)
r1 = find(r"review R1 ties: a later merge .* accepted = (\w+); same set of entries before and after = (\w+); same order of the answer = (\w+); last entry of the answer changed without any new entry = (\w+)")
r2 = find(r"review R2 non-canonical final polynomial: .* auditor accepts = (\w+), lookup = (\w+)")
r3 = find(r"review R3 span alignment: unaligned spans \(3,5\] accepted = (\w+), \(1,5\] accepted = (\w+) .* aligned span \(4,6\] accepted = (\w+)")
r4 = find(r"review R4 unused field groots\[0\]: untouched digest and proof accepted = (\w+); digest with groots\[0\] replaced: auditor accepts = (\w+), lookup accepted = (\w+); merge proof with its groots\[0\] replaced accepted = (\w+)")
r5 = find(r"review R5 field: (\d+) base operations checked against u128 arithmetic, mismatches = (\d+); extension inverse failures = (\d+)")
r6 = find(r"review R6 differential test: (\d+) mutated \(digest, proof\) pairs of (\d+) kinds written, the Rust verifier accepted (\d+)")
ag = [re.search(r"independent verifier agrees with the Rust verifier on (\d+) of (\d+) proofs", ln) for ln in chk]; ag = [m.groups() for m in ag if m]
assert r1.group(3) == "true" and r1.group(4) == "false" and r2.group(1) == "false" and r2.group(2) == "None" and r3.groups() == ("false", "false", "true") and r4.groups() == ("true", "false", "false", "false")
assert r5.group(2) == "0" and r5.group(3) == "0" and all(a == b for a, b in ag), "a review experiment does not show the required outcome"
big = max(int(b) for _, b in ag)
sp = find(r"split attack on verify_ledger.py .*: wrong history accepted=(\w+), older value accepted as newest=(\w+), hidden seal accepted=(\w+)")
crash = [ln for ln in chk if re.search(r"-> (rejected|ACCEPTED|uncaught)", ln)]
ex1 = find(r"exhaust: blocks 0\.\.5 with seal epochs in \{never, 1\.\.4\}.*?(\d+) reader answers .* mismatches=(\d+)")
ex2 = find(r"exhaust: blocks 0\.\.4 with seal epochs in \{never, 1\.\.3\}.*?flush=true: .*?(\d+) reader answers .* mismatches=(\d+)")
mc = find(r"model check: blocks 0\.\.5, epochs 1\.\.3: (\d+) seal-time assignments, violations of the prefix / exact-restriction / epoch-order properties: (\d+)")
mf = find(r"mutfuzz: mutated proofs tried=(\d+) accepted=(\d+) \(all with the reference answer: (\w+)\) wrong or second answers=(\d+) panics=(\d+)")
mb1 = find(r"maxblocks honest \(c=1, cap 2\^16\): auditor accepted all=(\w+) .* after entry 65536: newest=(\w+)")
mb2 = find(r"maxblocks beyond the cap: 40 more entries accepted=(\w+) \| entries of that epoch \(count, canonical block, probes\)=Some\(\((\d+), (\d+), (\d+)\)\)")
mb3 = find(r"maxblocks forged: auditor accepted all=(\w+) \| history before=Some\((\d+)\) \| after 17 forged seals: history \(entries, canonical block\)=Some\(\((\d+), (\d+)\)\) .* from the new digest=Some\((\d+)\)")
aq = [re.search(r"^\s+(\d+) messages \(\d+ bytes, cap (\d+)\): accepted (\d+) in .* = ([\d.]+) us each .* exceed the cap accepted=(\w+)", ln) for ln in chk]; aq = [m.groups() for m in aq if m]
ea = find(r"efamp: message of (\d+) bytes claiming (\d+) tags with no low bits: accepted=(\w+) .*one more than the pending cap\): accepted=(\w+)")
l4 = find(r"limbs4: correct cell layout: auditor accepted all \(incl\. flush\)=(\w+) lookup=Some\((\d+)\) \| wrong global layout \(4 limbs\): lookup accepted=(\w+) auditor step accepted=(\w+) \| reader with another tag length or query count accepts the same digest=(\w+)")
g0 = find(r"groots0: auditor accepts the same flush with groots\[0\] replaced by 0xAB\.\.AB: (\w+)")
sf = find(r"slotfull: honest server appended 29 ground labels: flush=(\w+) auditor accepted=(\w+)")
ss = find(r"slotspread: (.*)")
sv = find(r"slotvictim: no failure; alice wrote (\d+) more entries, history=Some\((\d+)\)")
un = find(r"unopenable \(listed under the seal tag of block 0\): .* history as of the epoch before=(\d+) entries")
hc = find(r"honestcollide: (\d+) runs .*?(\d+) reads of 6 self-colliding honest labels, mismatches with what was written=(\d+)")
assert sp.groups() == ("False", "False", "False") and len(crash) >= 3 and all(c.rstrip().endswith("rejected") for c in crash)
assert ex1.group(2) == "0" and ex2.group(2) == "0" and mc.group(2) == "0" and mf.group(3) == "true" and mf.group(4) == "0" and mf.group(5) == "0"
assert mb1.group(1) == "true" and mb1.group(2).startswith("Some") and mb2.group(1) == "true" and mb3.group(1) == "true"
assert len(aq) == 6 and all(a[2] == a[0] and a[4] == "false" for a in aq) and ea.group(3) == "false" and ea.group(4) == "false"
assert l4.groups()[2:] == ("false", "false", "false") and g0.group(1) == "false" and sf.groups() == ("true", "true") and "no failure" in ss.group(1) and hc.group(3) == "0"
us = [float(a[3]) for a in aq]
fills_b = dict(
    split="三种改动被接受：%s、%s、%s；格式不对的三种输入全部被拒绝" % sp.groups(),
    slot="29 个同地址标签：冲刷通过 %s，审计者接受 %s；每期一个碰撞标签连续 60 期：%s；预先填满某用户下一块的地址后，该用户又写了 %s 条，历史 %s 条" % (sf.group(1), sf.group(2), "无故障" if "no failure" in ss.group(1) else ss.group(1), sv.group(1), sv.group(2)),
    maxb="上限取 2^16 重跑：第 65,536 条之后仍可读；越过上限再写 40 条，全部可见（%s 条，%s 次探测）；17 个伪造封口之后历史仍可读（%s 条，其中 %s 条是所有者的），此前的状态仍可证明" % (mb2.group(2), mb2.group(4), mb3.group(3), mb3.group(2)),
    aud="每条消息 %.1f–%.1f 微秒，与桶里已有多少无关（1.6 万、3.2 万、6.4 万条，均匀和全在一个桶里两种）；超过上限的消息被接受：%s；非规范编码的 1 MB 消息被接受：%s" % (min(us), max(us), aq[0][4], ea.group(3)),
    unop="仍然如此：该标签此后读不出来，此前一期的状态（%s 条）仍可对新摘要证明" % un.group(1),
    hyg="改掉不使用的字段后审计者接受：%s；单元布局不对时查询接受 %s、审计者接受 %s；用别的标签长度或查询数的读者接受同一个摘要：%s" % (g0.group(1), l4.group(3), l4.group(4), l4.group(5)),
    exh="它的穷举比较（6 个块 × 4 期，每种封口时刻的组合）%s 个回答不一致 %s 个，带冲刷的一组 %s 个不一致 %s 个；对定义的穷举检查 %s 种组合违反 %s 次；%s 个被改动的证明里被接受的 %s 个回答都与参考一致，没有第二种回答，没有崩溃；自身地址相撞的诚实标签 %s 次读取不一致 %s 次。" % (f"{int(ex1.group(1)):,}", ex1.group(2), f"{int(ex2.group(1)):,}", ex2.group(2), f"{int(mc.group(1)):,}", mc.group(2), mf.group(1), mf.group(2), f"{int(hc.group(2)):,}", hc.group(3)))
PART_B = open(root + "/research/foldlog/docgen/review_b.md").read()
for k, v in fills_b.items(): PART_B = PART_B.replace("{%s}" % k, v)
assert "{" not in PART_B.replace("{{", "").replace("}}", ""), "unfilled placeholder in review_b.md"
sg = find(r"pins of single-use commitments: batch table pin unchanged \(merge, chain audit\)=\((\w+), (\w+)\), changed=\((\w+), (\w+)\) \| skip proof with its multiplicity pins accepted=(\w+), one multiplicity pin changed=(\w+), removed=(\w+)")
dgm = find(r"exact degree in the lookup chain .*: with layer pins: honest accepted=(\w+) shifted \(merge, chain audit\)=\((\w+), (\w+)\) lookup accepted=(\w+) \| without layer pins: honest accepted=(\w+) shifted \(merge, chain audit\)=\((\w+), (\w+)\) lookup accepted=(\w+)")
# with shared query positions a changed batch pin changes the positions, so the chain audit of the same transition fails as well
assert sg.groups() == ("true", "true", "false", "false", "true", "false", "false") and dgm.groups() == ("true", "false", "false", "false", "true", "false", "false", "false")
PART_C = open(root + "/research/foldlog/docgen/review_c.md").read()
PART_C = PART_C.replace("{single}", "批表的钉值被改后合并证明被接受 %s；跳跃证明带钉值时被接受 %s，改掉一个匹配位钉值后被接受 %s，去掉后被接受 %s" % (sg.group(3), sg.group(5), sg.group(6), sg.group(7)))
PART_C = PART_C.replace("{degree}", "把一张表的一列换成次数恰为 n、槽位取值不变的多项式，诚实的转移被接受 %s，换过之后合并证明、链审计、查询被接受 %s、%s、%s（有层钉值），%s、%s、%s（无层钉值）。" % (dgm.group(1), dgm.group(2), dgm.group(3), dgm.group(4), dgm.group(6), dgm.group(7), dgm.group(8)))
assert "{" not in PART_C, "unfilled placeholder in review_c.md"
# ---- reviews D (rewritten ledger) and E (pins and batching)
def allf(pat): return [m for m in (re.search(pat, ln) for ln in chk) if m]
ws = allf(r"py_ws_attack: .* verify_ledger.py accepts two proofs with DIFFERENT answers: (\w+)"); assert len(ws) == 2 and all(m.group(1) == "False" for m in ws)
em1 = find(r"emptyext: honest server, honest writers, flush threshold m = 1 \| epoch 1 \(four labels\): flush=(\w+) auditor accepted=(\w+) \| epoch 2 \(the fifth label\): flush=(\w+) .* -> auditor: accepted, same digest=(\w+)")
em2 = allf(r"emptyext: (\d+) honest runs with arbitrary .* m = (\d), 16 epochs: runs in which the auditor rejected an honest epoch message = (\d+)")
assert em1.groups() == ("true", "true", "false", "true") and len(em2) == 3 and all(m.group(3) == "0" for m in em2)
cp = find(r"capshift: every exponent above 62 refused by params_ok, auditor and reader: (\w+)"); cps = allf(r"max_blocks_log=64 .*\| rust: reject\s+\| python: reject"); cr = find(r"caprec: walk returned, probes = Some\((\d+)\); verifier \(entries, canonical block\) = Some")
assert cp.group(1) == "true" and len(cps) == 2
rb0 = find(r"rebuildcost: one new tag, no flush\s+\| message (\d+) bytes \| accepted with the server's digest=(\w+) \| auditor \S+, (\d+) hash calls counted by the auditor, (\d+) tags still pending")
rb1 = allf(r"rebuildcost: one new tag, flush of ONE tag\s+\| message (\d+) bytes \| accepted with the server's digest=(\w+) \| auditor \S+, (\d+) hash calls")
assert rb0.group(2) == "true" and len(rb1) == 3 and all(m.group(2) == "true" and int(m.group(3)) < 1000 for m in rb1)
mfx = [m for m in (re.search(r"independent ledger verifier agrees with the Rust verifier on (\d+) of (\d+) proofs \((\d+) accepted, (\d+) rejected\)", ln) for ln in chk) if m]; assert len(mfx) >= 2; mfe = mfx[1]    # the second such line is the export of the mutation fuzz
mfall = allf(r"independent ledger verifier agrees with the Rust verifier on (\d+) of (\d+) proofs"); assert all(m.group(1) == m.group(2) for m in mfall) and len(mfall) >= 2
pd = find(r"py_diff: (\d+) files, (\d+) cases: python == rust on (\d+); accepted by python (\d+); exceptions escaping read\(\) (\d+)"); assert pd.group(2) == pd.group(3) and pd.group(5) == "0"
lax = [ln for ln in chk if re.search(r"^  (opening|probe|index row|bucket): .* -> ", ln)]; assert len(lax) >= 10 and all(l.rstrip().endswith("rejected") for l in lax)
wr = find(r"wrap: honest server and writer, cap 4, c = 1: auditor accepted all=(\w+) .* history has Some\((\d+)\) entries; entry k visible, k = 0\.\.7: \[(.*?)\]"); assert wr.group(1) == "true" and wr.group(2) == "8" and "false" not in wr.group(3)
exd = allf(r"reviewd exh: .*?(\d+) reader answers compared with the reviewer's definition: mismatches=(\d+) \| L2 violations on the reader's own answers=(\d+)"); rt = find(r"reviewd randtree: .*?(\d+) reader answers .* mismatches=(\d+) \| L2 violations on the reader's own answers=(\d+)")
assert len(exd) == 2 and all(m.group(2) == "0" and m.group(3) == "0" for m in exd) and rt.group(2) == "0" and rt.group(3) == "0"
fills_d = {"ws": "同一组攻击输入现在四份全部被拒绝，两个问题上“接受两个不同回答”均为否；Python 与 Rust 在 %s 份导出的账本证明上逐一相同" % max(int(m.group(2)) for m in mfall),
           "empty": "同一组五个标签：第二期不发布冲刷，审计者接受且摘要相同，此后各期照常；任意标签、冲刷间隔 1–3 的 %s 次诚实运行里被拒绝的期数为 0" % (3 * int(em2[0].group(1))),
           "cap": "指数 63、64、65、200 被参数检查、审计者、读者全部拒绝，Python 也拒绝；指数 62 下 62 个伪造封口的最深遍历正常返回（%s 个探查）" % cr.group(1),
           "rebuild": "待并入表里有 %s 个标签时，冲刷一个标签那一期审计者做 %s 次哈希（修正前约 266,000 次；不冲刷时 %s 次）" % (format(int(rb0.group(4)), ","), "–".join(sorted({m.group(3) for m in rb1}, key=int)), rb0.group(3)),
           "mut": "变异测试导出的 %s 份证明（%s 份被接受，%s 份被拒绝），Rust 与 Python 逐一相同；另一组带冲刷和小上限的 %s 份也相同" % (mfe.group(2), mfe.group(3), mfe.group(4), pd.group(2)),
           "lax": "%d 种写法全部被拒绝" % len(lax), "wrap": "计数越过 2^32 之后继续写入的条目全部可见"}
PART_D = open(root + "/research/foldlog/docgen/review_d.md").read()
for k, v in fills_d.items(): PART_D = PART_D.replace("{%s}" % k, v)
assert "{" not in PART_D, "unfilled placeholder in review_d.md"
qe = find(r"quiet epochs: (\d+) of (\d+) transitions accepted .* among them (\d+) of (\d+) epochs without updates .* for a quiet transition: tried=(\d+) accepted=(\d+)")
qs = find(r"quiet epochs: skip proof over \(8, 16\] accepted=(\w+) with level field (\d+); with any other level field accepted=\[(.*?)\] .* \(6, 8\] accepted=(\w+)")
trs = allf(r"trace with epochs without updates \((\w)\): transitions accepted (\d+)/(\d+) lookups correct (\d+)/(\d+)"); mal = find(r"malformed input for verify_lookup.py: (\d+) cases, all rejected without an exception: (\w+)")
assert qe.group(1) == qe.group(2) and qe.group(3) == qe.group(4) and qe.group(6) == "0" and qs.group(1) == "true" and "true" not in qs.group(3) and qs.group(4) == "true"
assert len(trs) == 3 and all(m.group(2) == m.group(3) and m.group(4) == m.group(5) for m in trs) and mal.group(2) == "True"
fills_e = {"quiet": "开头、合并之后、连续几期没有更新的序列：%s 次转移全部被接受（其中 %s 期没有更新），查询全部正确；空期转移的结构字段取任何别的值（%s 种）都被拒绝；审阅者的三份日志各 %s 次转移全部通过" % (qe.group(2), qe.group(4), format(int(qe.group(5)), ","), trs[0].group(3)),
           "malformed": "%s 种格式不对的输入全部被拒绝，没有异常" % mal.group(1), "spant": "该字段取任何别的值，跳跃证明都被拒绝"}
PART_E = open(root + "/research/foldlog/docgen/review_e.md").read()
for k, v in fills_e.items(): PART_E = PART_E.replace("{%s}" % k, v)
assert "{" not in PART_E.replace("{−q}", ""), "unfilled placeholder in review_e.md"
au = find(r"independent auditor agrees with the Rust verifiers on accept/reject for (\d+) of (\d+) transitions and flushes \((\d+) accepted, (\d+) rejected\); the two partial verdicts \(merge, chain audit\) also agree for (\d+)")
aup = allf(r"independent auditor agrees with the Rust verifiers on accept/reject for (\d+) of (\d+) transitions and flushes")[1]; assert aup.group(1) == aup.group(2)
la = find(r"independent ledger auditor: (\d+) epoch messages \((\d+) with a flush\) and (\d+) tampered messages; it reaches the same digest as the Rust auditor, or rejects when it rejects, on all of them \((\d+) tampered messages accepted by both")
am = find(r"malformed transitions for verify_audit.py: (\d+) cases, all rejected without an exception: (\w+)"); assert am.group(2) == "True"
spn = find(r"independent verifier of skip proofs agrees with the Rust verifier on (\d+) of (\d+) \((\d+) accepted: the (\d+) intact ones; (\d+) rejected\)"); assert spn.group(1) == spn.group(2)
fau = find(r"independent verifier of full chain audits agrees with the Rust verifier on (\d+) of (\d+) \((\d+) accepted, (\d+) rejected\)"); assert fau.group(1) == fau.group(2)
au2 = find(r"accepted cases: (\d+) intact, (\d+) damaged \(must be 0"); assert au.group(1) == au.group(2) == au.group(5) and au2.group(2) == "0"
assert all(m.group(2) == "0" for m in allf(r"accepted cases: (\d+) intact, (\d+) damaged \(must be 0")), "the Python auditor accepts a damaged transition or flush"
# ---- review G (the proofs) and review F (code of the last changes; its record is written when it has reported)
r6g = find(r"review R6 differential test: (\d+) mutated \(digest, proof\) pairs of (\d+) kinds written")
PART_G = open(root + "/research/foldlog/docgen/review_g.md").read().replace("{epoch}", "期号不是域元素的摘要并入了与 Python 逐一比较的 %s 份查询证明里" % r6g.group(1))
# ---- review F (code of the last changes): every "after the fix" entry is read from the check log
def badp(): return [ln for ln in chk if ln.startswith("badparams:")]
fq = find(r"f_quiet\.json: (\d+) cases, python and rust agree on (\d+); disagreements: none"); fa = find(r"f_alt\.json: (\d+) cases, python and rust agree on (\d+); disagreements: none")
fs = find(r"f_struct\.json: (\d+) cases, python and rust agree on (\d+); disagreements: none"); assert fq.group(1) == fq.group(2) and fa.group(1) == fa.group(2) and fs.group(1) == fs.group(2)
bp = badp(); assert len(bp) == 5 and not any("PANIC" in ln or "params_ok=true" in ln or "returned true" in ln or "accepted=true" in ln for ln in bp) and "refused" in bp[4], "a verifier accepts or panics on parameters out of range"
bsz = find(r"batchsize: transitions re-proved with another batch-table size: tried=(\d+) accepted=(\d+)")
apf = find(r"altproof: other audits of the same transition with the canonical target: tried=(\d+) accepted by Rust=(\d+) \| other target levels: tried=(\d+) accepted by Rust=(\d+)"); assert apf.group(4) == "0"
ckl = [ln for ln in chk if ln.startswith("cutkept: epoch")]; assert ckl and all("accepted with the same digest: 0 " in ln for ln in ckl), "a flush message has a second accepted (cut, kept)"
lxa = find(r"py_lax_audit: (\d+) of (\d+) changed encodings accepted"); assert lxa.group(1) == "0"
mmc = find(r"mmcs: (\d+) random mixed-size trees .*?: honest openings accepted (\d+)/(\d+) \| wrong openings .*? accepted (\d+)/(\d+)"); assert mmc.group(2) == mmc.group(3) and mmc.group(4) == "0"
sfz = find(r"structfuzz: structurally mutated transitions and flushes tried=(\d+) \| panics of the Rust verifiers=(\d+) \| still accepted=(\d+)"); assert sfz.group(2) == "0"
sfa = [ln for ln in chk if ln.startswith("structfuzz: ACCEPTED after mutation")]; assert all("old digest" in ln for ln in sfa), "an accepted structural mutation does not involve the old digest"
struct_acc = ("仍被接受的 %s 份改的都是审计者自己持有的旧摘要" % sfz.group(3)) if sfz.group(3) != "0" else "仍被接受 0 份（审阅时仍被接受的那些，改的是旧摘要里验证者不读的字段，或把新旧摘要的期号一起平移；证明吸收陈述之后它们也被拒绝，见 9.11 节）"
spf = find(r"spans: (\d+) aligned dyadic intervals .*?: honest skip proofs accepted (\d+)/(\d+) .*? other level fields: tried=(\d+) accepted=(\d+) \| proof removed, added or taken from another interval, every level field: tried=(\d+) accepted=(\d+) \| panics=(\d+)")
assert spf.group(2) == spf.group(3) and spf.group(5) == "0" and spf.group(7) == "0" and spf.group(8) == "0"
swd = find(r"sweep: (\d+) honest dictionary runs .*?: transitions=(\d+) \(without updates: (\d+)\) rejected by the auditor=(\d+) \| lookups=(\d+) wrong=(\d+)"); assert swd.group(4) == "0" and swd.group(6) == "0"
swl = find(r"lsweep: (\d+) honest ledger runs .*?: epochs=(\d+) rejected by the auditor=(\d+) digests differ=(\d+) \| flushes published=(\d+) .*? history lookups=(\d+) wrong=(\d+)"); assert swl.group(3) == "0" and swl.group(4) == "0" and swl.group(7) == "0"
import json as _json
tef = next(_json.loads(ln) for ln in chk if ln.startswith("{") and '"strategy":"two transitions' in ln); assert tef["forgeries"] == tef["runs"]
tfz = allf(r"py_typefuzz (\w+): (\d+) accepted base cases, (\d+) single-node replacements tried \| verifier raised: (\d+) \| accepted with the same answer: (\d+) \| accepted with a DIFFERENT answer: (\d+)")
assert len(tfz) == 3 and all(m.group(4) == "0" and m.group(6) == "0" for m in tfz), "a Python verifier raises or gives another answer under type fuzzing"
fills_f = {"quiet": "它导出的 %s 份诚实转移（含全部空期）上，Python 审计器与 Rust 逐一相同（当时是 22/32）" % fq.group(1),
           "alt": "重新出证的 %s 份和结构变异的 %s 份上逐一相同" % (fa.group(1), fs.group(1)),
           "badparams": "五组这样的参数：验证者全部返回拒绝，没有中止；账本的参数检查全部判为不合格，构造函数拒绝",
           "malle": "批表改大后重新出证 %s 次里 %s 次仍被接受（有意保留）；同一目标层下别的审计 %s 次里 %s 次被接受（都是把后缀审计换成整链审计），别的目标层 %s 次里 0 次；冲刷消息别的（切点, 留下的位置）被接受 0 次" % (bsz.group(1), bsz.group(2), apf.group(1), apf.group(2), apf.group(3)),
           "lax": "%s 种写法全部被拒绝（当时 16 种被接受）" % lxa.group(2),
           "mmcs": "诚实打开 %s/%s，错误打开被接受 0/%s" % (mmc.group(2), mmc.group(3), mmc.group(5)),
           "struct": "%s 份，中止 0 次；%s；导出的 %s 份上 Python 与 Rust 逐一相同" % (format(int(sfz.group(1)), ","), struct_acc, fs.group(1)),
           "spans": "%s 个区间，诚实的 %s/%s 被接受，别的层号 %s 次、别的证明 %s 次全部被拒绝" % (spf.group(1), spf.group(2), spf.group(3), spf.group(4), spf.group(6)),
           "sweep": "字典 %s 次运行、%s 次转移（%s 次没有更新）、%s 次查询，账本 %s 次运行、%s 期、%s 次冲刷、%s 次历史查询；被拒绝 0，查错 0" % (swd.group(1), format(int(swd.group(2)), ","), format(int(swd.group(3)), ","), format(int(swd.group(5)), ","), swl.group(1), format(int(swl.group(2)), ","), swl.group(5), format(int(swl.group(6)), ",")),
           "twoepoch": "q=%d 时 %d 次里 %d 次成功，两期平均各 %.0f 和 %.0f 次尝试（预计 %.1f）" % (tef["q"], tef["runs"], tef["forgeries"], tef["mean_attempts_epoch1"], tef["mean_attempts_epoch2"], tef["predicted_each_((1+rate)/2)^-q"]),
           "typefuzz": "；".join("%s %s 次，异常 0，回答不同 0，仍被接受 %s" % ({"audit": "审计器", "lookup": "查询验证器", "ledger": "账本验证器"}[m.group(1)], format(int(m.group(3)), ","), m.group(5)) for m in tfz),
           "cutkept": "别的写法被接受 0 次"}
PART_F = open(root + "/research/foldlog/docgen/review_f.md").read()
for k, v in fills_f.items(): PART_F = PART_F.replace("{%s}" % k, v)
assert "{" not in PART_F.replace("{−q}", ""), "unfilled placeholder in review_f.md"
SEC_F = "### 9.7 审阅 F：最后一轮改动的代码\n\n" + PART_F
lmm = find(r"Lemma M over F_(\d+), .*?: no violation of the bound l\*N in (\d+) instances; largest counts of bad z for l = 1, 2, 3: \[(.*?)\] \(bound \[(.*?)\]\)")
tlv = find(r"chain transcript binds the top level: .* first-round challenges differ: xi=(\w+) z=(\w+) alpha=(\w+)"); assert tlv.groups() == ("true", "true", "true")
PART_G = PART_G.replace("{toplevel}", "审阅者例子里那样的两份摘要，第一轮的三个挑战现在都不同")
PART_G = PART_G.replace("{lemma_m}", "%s 组里没有超过上界的，l=1、2、3 时最多 %s 个（上界 %s）" % (lmm.group(2), lmm.group(3), lmm.group(4)))
assert "{" not in PART_G.replace("{−", "").replace("{i+1}", "").replace("{a+1}", "").replace("{i−1}", ""), "unfilled placeholder in review_g.md"
# ---- review H (referee of the ledger proofs) and review I (code changed after review F): every figure is read from the check log
def after(pat, k):
    i = next(i for i, ln in enumerate(chk) if re.search(pat, ln)); return chk[i + 1:i + 1 + k]
def rd(name):
    q = root + "/research/foldlog/docgen/" + name
    return open(q).read().strip() if _os.path.exists(q) else None
import os as _os
hd = find(r"H5: wrote (\d+) worlds, (\d+) answered queries, (\d+) flushes .*?; state after each of (\d+) epochs = one triple per log position")
hm = find(r"(\d+) worlds, (\d+) queries: (\d+) disagreements with the model of the definition \((\d+) queries without a proof on both sides\); (\d+) earlier-digest answers"); assert hm.group(3) == "0"
cdf = allf(r"cap=(\d+) N=(\d+) E=(\d+) mode=(\w+) samples=(\d+): instances=(\d+) failures=(\d+)"); assert len(cdf) >= 4 and all(m.group(7) == "0" for m in cdf), "the enumeration over the referee's model has a failure"
abf = allf(r"cap=(\d+) E=(\d+) ALL: (\d+) assignments of seal epochs, (\d+) failures"); assert len(abf) >= 2 and all(m.group(4) == "0" for m in abf)
mut = allf(r"mutation (\w+)\s*: caught after (\d+) instances"); assert len(mut) == 4, "a planted error is not caught by the referee's checker"
ocv = allf(r"owner_cover cap=(\d+) N=(\d+) E=(\d+): (\d+) instances, (\d+) \(instance, epoch\) pairs, .*? rule as first written (\d+), refined rule (\d+) \(must be 0\) \| .*?: (\d+) \(must be 0\)"); assert len(ocv) >= 3 and all(m.group(7) == "0" and m.group(8) == "0" for m in ocv)
ucv = allf(r"unopenable_char cap=(\d+) N=(\d+) E=(\d+): (\d+) instances with one unopenable position, (\d+) queries \((\d+) without a proof\); queries where the text's characterisation is wrong: (\d+)"); assert len(ucv) >= 3 and all(m.group(7) == "0" for m in ucv)
h3 = after(r"^H3: ", 4); assert "accepted" in h3[0] and "(3, 2)" in h3[0] and "NO PROOF" in h3[1] and "accepted" in h3[3] and "(3, 2)" in h3[3], "scenario H3 does not show what the text says"
h6 = after(r"^H6: ", 2); assert "NO PROOF" in h6[0] and "accepted" in h6[1], "scenario H6 does not show what the text says"
h1 = after(r"^H1: block cap = 32 ", 2); h1m = re.search(r"entries \(position, epoch\) = \[\(0, 1\)\], canonical block = (\d+), probes = (\d+)", h1[1]); assert h1m and "canonical block = 0" in h1[0], "scenario H1 does not show what the text says"
h4 = find(r"H4: params_hash == label_hash\('P' \|\| parameter words\): (\w+)"); assert h4.group(1) == "false"
oc2 = allf(r"(owner_cover2 cap=\d+ N=\d+ E=\d+ mode=\w+ samples=\d+): instances=(\d+) \| history queries=(\d+) \| SUB \(1\) triples=(\d+) violations=(\d+) \| NSUB \(2'\) cases=(\d+) violations=(\d+) \| RULE ideal: instances failing=(\d+) \| RULE real: instances failing=(\d+)")
assert len(oc2) >= 2 and all(m.group(5) == "0" and m.group(7) == "0" and m.group(8) == "0" and m.group(9) == "0" for m in oc2), "the referee's second-pass check of the owner rule fails"
uc2 = allf(r"(unopen_char2 cap=\d+ N=\d+ E=\d+ mode=\w+ samples=\d+): instances=(\d+) \| GEN queries=(\d+) violations=(\d+) \| SEAL positions/query=(\d+) violations=(\d+) \| BLOCK positions/query=(\d+) violations=(\d+)")
assert len(uc2) >= 2 and all(m.group(4) == "0" and m.group(6) == "0" and m.group(8) == "0" for m in uc2), "the referee's second-pass check of capability 3 fails"
fr = [ln for ln in chk if "recipe keeps V=" in ln or "decreasing order, one per epoch" in ln]
assert any("recipe keeps V=False" in ln for ln in fr) and all("keeps V=True" in ln for ln in fr if "decreasing order" in ln), "the forged-seal placement check does not show what the text says"
pc = [ln for ln in chk if ln.startswith("cap=") and "newest-value probes match the formula" in ln]
assert len(pc) >= 2 and all(": True []" in ln for ln in pc), "the probe-count formula fails"
r2 = find(r"field mutations tried: (\d+), of which not bound: (\d+)"); assert r2.group(2) == "0", "a digest field is not bound by the statement"
fills_h = {"h_unopen": "检查日志里记录了这个场景（它是服务器做得到的事，不是通过与否的检查）：查最新值的读者得到伪造的条目和被接受的证明，所有者的完整历史没有证明；按新的监控规则逐期查询时，所有者拿到同一条伪造的条目",
           "h_indexrow": "同样记录在检查日志里：冲刷之后连第 1 期末的状态也没有证明，那一层被诚实地重写之后恢复",
           "h_cap": "记录在检查日志里（块号上限 32）：伪造之后历史仍只显示所有者的一条，规范块号从 0 变成 %s，探测 %s 次" % (h1m.group(1), h1m.group(2)),
           "h_mut": "它的检查程序里故意放的四种错误都被抓到（并入检查套件）",
           "h_domain": "参数哈希不再是任何标签哈希（检查套件里的一行）",
           "h_diff": "真实的读者和审计者对照它的模型，%s 个对抗性的世界、%s 次查询，结论不同 0 次（%s 次两边都没有证明），%s 个对更早摘要的回答与最后一个摘要相同，%s 期每期之后审计者的状态都是每个位置一个三元组" % (hd.group(1), format(int(hm.group(2)), ","), format(int(hm.group(4)), ","), format(int(hm.group(5)), ","), format(int(hd.group(4)), ",")),
           "h_enum": "对定义模型的枚举 %d 批共 %s 个实例（含无效的、打不开的候选和相撞的标签），反例 0" % (len(cdf), format(sum(int(m.group(6)) for m in cdf), ",")),
           "h_abs": "封口期号的全部指派 %d 批共 %s 种，反例 0" % (len(abf), format(sum(int(m.group(3)) for m in abf), ",")),
           "h_second": rd("review_h_second.md") or "**第二遍复核的结果在写这一段时还没有返回。**",
           "h2_owner": "；".join("%s（%s 个实例，SUB %s 个三元组，NSUB %s 个用例，违反 %s/%s，规则本身 %s/%s 个实例失败）" % (m.group(1), format(int(m.group(2)), ","), format(int(m.group(4)), ","), format(int(m.group(6)), ","), m.group(5), m.group(7), m.group(8), m.group(9)) for m in oc2),
           "h2_unopen": "；".join("%s（GEN %s 次查询，封口 %s 次，块 %s 次，违反 %s/%s/%s）" % (m.group(1), format(int(m.group(3)), ","), format(int(m.group(5)), ","), format(int(m.group(7)), ","), m.group(4), m.group(6), m.group(8)) for m in uc2)}
PART_H = open(root + "/research/foldlog/docgen/review_h.md").read()
for k, v in fills_h.items(): PART_H = PART_H.replace("{%s}" % k, v)
assert not re.search(r"\{[a-z_0-9]+\}", PART_H), "unfilled placeholder in review_h.md"
ub = find(r"statement binding: cases accepted by the Rust verifiers .*?: (\d+)"); ub2 = after(r"^statement binding: ", 2)
ubm = re.search(r"for (\d+) of (\d+) transitions and flushes \((\d+) accepted, (\d+) rejected\)", ub2[0]); ubn = re.search(r"accepted cases: (\d+) intact, (\d+) damaged", ub2[1]); assert ubm.group(1) == ubm.group(2) and ubn.group(2) == "0" and ubn.group(1) == ubm.group(3)
gate = find(r"lookup parameter gate: disagreements between Rust and Python \(must be 0\): (\d+)"); assert gate.group(1) == "0"
assert find(r"efalloc: ef_decode returned None \(reject\)"), "the tag decoder does not reject the inflated count"
efs = find(r"^ef: (\d+) lists: round trip failures=(\d+) \| (\d+) damaged encodings: accepted=(\d+) .*? \| accepted byte strings that are not the encoder's output=(\d+) \| lists returned unsorted or out of range=(\d+) \| decoder panics=(\d+)"); assert efs.group(2) == efs.group(5) == efs.group(6) == efs.group(7) == "0"
efd = find(r"ef_diff: (\d+) byte strings, python accepts (\d+), disagreements with Rust: (\d+), other exception types inside ef_decode: \{\}"); assert efd.group(3) == "0"
lau = allf(r"laudit seed (\d+): .*?epoch messages=(\d+) \(flushes (\d+), with kept positions (\d+)\) \| alternatives tried=(\d+) accepted=(\d+) with an unexpected verdict=(\d+) \| tampered tried=(\d+) accepted=(\d+)"); assert len(lau) >= 4 and all(m.group(7) == "0" for m in lau)
ldf = find(r"ldiff: (\d+) files, (\d+) epoch messages, (\d+) alternatives and tampered messages \((\d+) accepted by python\); disagreements with the Rust auditor \(verdict or digest\): (\d+); uncaught exceptions: (\d+); state changed by a rejected message: (\d+)"); assert ldf.group(5) == ldf.group(6) == ldf.group(7) == "0"
pmu = find(r"Python verifiers, malformed containers: uncaught exceptions \(must be 0\): (\d+)"); assert pmu.group(1) == "0"
c2 = find(r"C2: the Python auditor's digest has the key set of the Python reader: (\w+) .*? the reader's key check takes it: (\w+) \(must be True\), with a pending count added: (\w+), with one key removed: (\w+)"); assert c2.groups() == ("True", "True", "False", "False")
c4 = find(r"C4: python auditor with logb=25: params_ok=(\w+)"); assert c4.group(1) == "False"
ltf = find(r"ltypefuzz: (\d+) mutated messages: rejected (\d+), accepted with another digest (\d+), accepted with the honest digest \(second encoding\) (\d+), uncaught exceptions (\d+), state changed by a reject (\d+)"); assert ltf.group(4) == ltf.group(5) == ltf.group(6) == "0"
stf = find(r"span_typefuzz: (\d+) mutated skip proofs / full audits: rejected (\d+), still accepted (\d+), exceptions leaving the verifier (\d+)"); assert stf.group(3) == stf.group(4) == "0"
pks = find(r"peaks_shape: (\d+) \(size, batch\) pairs .*?: failures (\d+)"); assert pks.group(2) == "0"
cut = find(r"cutspace: flushes of every subset of the pending tags: (\d+) published, (\d+) accepted with the server's digest, (\d+) rejected or with another digest, (\d+) pairs of different subsets with one digest \| every \(cut, kept\) for one proof: tried=(\d+) accepted=(\d+) \(one per state expected\), wrong verdicts=(\d+) \| kept list reordered or with repeats: tried=(\d+) accepted=(\d+) \| panics=(\d+)")
assert int(cut.group(1)) > 0 and cut.group(1) == cut.group(2) and cut.group(3) == cut.group(4) == cut.group(7) == cut.group(9) == cut.group(10) == "0"
hol = find(r"^honest \(ledger\): (\d+) runs over (\d+) parameter sets, (\d+) epochs: flushes=(\d+) .*? honest messages rejected \(not for the cap\)=(\d+) \| runs stopped because the pending table would exceed its cap=(\d+) \| digests differ=(\d+) \| history lookups=(\d+) wrong=(\d+)"); assert hol.group(5) == hol.group(7) == hol.group(9) == "0"
hod = find(r"^honest \(dictionary\): (\d+) runs: transitions=(\d+) \(without updates (\d+)\) rejected=(\d+) \| lookups=(\d+) wrong=(\d+) \| skip proofs=(\d+) rejected=(\d+) \| full audits=(\d+) rejected or chain differs=(\d+) \| runs ended by a batch that could not be placed \(refused, dictionary unchanged\)=(\d+)"); assert hod.group(4) == hod.group(6) == hod.group(8) == hod.group(10) == "0"
assert not any("honest: PANIC" in ln or "honest: FAILURE" in ln for ln in chk), "an honest run of review I's sweep fails"
dfz = allf(r"dfuzz seed (\d+) .*?: mutated cases tried=(\d+) \| panics of the Rust verifiers=(\d+) \| still accepted=(\d+)"); assert len(dfz) >= 2 and all(m.group(3) == "0" for m in dfz)
ddf = find(r"ddiff: (\d+) transitions/flushes, (\d+) skip proofs, (\d+) full audits \((\d+) accepted by python\); disagreements with Rust: (\d+); uncaught exceptions: (\d+)"); assert ddf.group(5) == ddf.group(6) == "0"
dfk = find(r"dfuzz: kinds of mutated cases still accepted: (\d+); of these, kinds other than a skip without a proof .*?: (\d+)"); assert dfk.group(2) == "0"
bcp = find(r"blockcap: exponent 63: params_ok = (\w+)"); assert bcp.group(1) == "false"
dfl = find(r"dictfull: .*?: (\d+) labels with one address .*?: all published transitions accepted and refused updates left the dictionary unchanged=(\w+) \| updates refused=(\d+) \(expected (\d+)\)"); assert dfl.group(2) == "true" and dfl.group(3) == dfl.group(4)
lgb = find(r"logb: Auditor::new returned after .*?; pending table has (\d+) buckets")
mapi = find(r"overflow-checked build: mergeapi: merge::verify with a table of level (\d+) \(g = (\d+)\): (.*)$"); assert "returned false" in mapi.group(3)
efp = find(r"overflow-checked build: tag decoder on 300,000 damaged encodings, lines mentioning a panic \(must be 0\): (\d+)"); assert efp.group(1) == "0"
fills_i = {"i_unbound": "它的例子现在全部被拒绝：%s 份转移和冲刷里被接受的只有没有改动的 %s 份，Python 审计者逐一相同，被改动而仍被接受的 0 份；跳跃证明和整链审计的各个例子同样只有没有改动的被接受" % (ubm.group(2), ubm.group(3)),
           "i_dfuzz": "它的摘要变异工具：%s 个被改动的用例，中止 0 次；仍被接受的 %s 个全部是“两端在第 t 层及以下都没有表”的跳跃（不带证明，验证者直接比较两个摘要，3.8 节）；导出的 %d 个上 Python 与 Rust 结论相同" % (format(int(dfz[0].group(2)), ","), dfz[0].group(4), int(ddf.group(1)) + int(ddf.group(2)) + int(ddf.group(3))),
           "i_logb": "25 位被参数检查拒绝（Rust 和 Python）；16 位时审计者启动不到一秒；Python 审计者第二条消息起不再与桶数成正比",
           "i_gate": "它的用例上 Rust 与 Python 结论不同 0 次",
           "i_ef": "那条 40 MB 的消息在 2 GB 地址空间限制下被立即拒绝；%s 张表往返无误，%s 个被改动的编码里没有一个不是编码器输出而被接受的；Rust 与 Python 的解码器在 %s 个字节串上一致" % (format(int(efs.group(1)), ","), format(int(efs.group(3)), ","), format(int(efd.group(1)), ",")),
           "i_exc": "它的畸形输入上未捕获的异常 0 次；账本消息的类型变异 %s 次、跳跃证明和整链审计的类型变异 %s 次，异常 0，第二种写法 0" % (format(int(ltf.group(1)), ","), format(int(stf.group(1)), ",")),
           "i_keys": "Python 审计者输出的摘要被 Python 读者的键检查接受；多一个或少一个键都被拒绝",
           "i_full": "%s 个地址相同的标签逐个写入：放不下的那 %s 个被拒绝，字典不变，其余转移全部被接受；诚实运行的扫描里没有中止" % (dfl.group(1), dfl.group(3)),
           "i_minor": "打开溢出检查的构建上，层号超出范围的表被拒绝而不中止；参数哈希不再是标签哈希",
           "i_laudit": "账本审计者 Rust 对 Python：%s 个文件、%s 条每期消息、%s 条替代的和被改动的消息，结论或摘要不同 0 条，未捕获的异常 0 次，被拒绝的消息改变状态 0 次" % (ldf.group(1), format(int(ldf.group(2)), ","), format(int(ldf.group(3)), ",")),
           "i_cut": "对待并入标签的每个非空子集做的 %s 次冲刷全部被接受且摘要两两不同，%s 个（切点, 留下的位置）取值里每个状态恰好接受一个" % (cut.group(1), format(int(cut.group(5)), ",")),
           "i_honest": "诚实的运行：账本 %s 次（%s 期、%s 次冲刷、%s 次历史查询），字典 %s 次（%s 次转移、%s 份跳跃证明、%s 次整链审计），被拒绝 0，查错 0" % (hol.group(1), hol.group(3), hol.group(4), format(int(hol.group(8)), ","), hod.group(1), hod.group(2), hod.group(7), hod.group(9)),
           "i_misc": "日志各峰的计算对照逐叶构造的山脉 %s 组无一不符；块号上限的指数取 63 时被拒绝；打开溢出检查的构建上它的摘要变异、账本消息变异、标签解码和诚实运行都没有中止" % format(int(pks.group(1)), ","),
           "i_second": rd("review_i_second.md") or "**第二遍复核的结果在写这一段时还没有返回。**"}
PART_I = open(root + "/research/foldlog/docgen/review_i.md").read()
for k, v in fills_i.items(): PART_I = PART_I.replace("{%s}" % k, v)
assert not re.search(r"\{[a-z_0-9]+\}", PART_I), "unfilled placeholder in review_i.md"

SEC_H = "### 9.10 审阅 H：标签账本的证明\n\n" + PART_H
SEC_I = "### 9.11 审阅 I：审阅 F 之后的代码改动\n\n" + PART_I
text = f"""## 9. 独立审阅记录

2026-12-01 我让七个另行启动的模型实例各拿一份代码和规范的私有拷贝做对抗审阅（A–G）：一个审证明系统这一层的代码（域、Merkle、折叠链、合并论证、字典的各个验证器和 Python 查询验证器），一个审标签账本这一层的代码（读者规则、审计者、日志、待并入表和账本的 Python 验证器），一个对照被引用的论文核对数学论证。交给它们的是代码、第 2–3 节或第 8 节的原文、威胁模型、要守住的性质和已知问题的清单；没有给我的结论，也没有给测试结果。**它们不是人类密码学家，这不是同行评审，也不构成安全性证明。** 它们的作用是找到我自己的测试没有覆盖的情形，事实上也找到了。

### 9.1 审阅 A：证明系统

结论：没有找到能让验证者接受错误陈述的办法（精确读取、只增、合并与冲刷的可靠性、跳跃证明、钉值与审计规则五项）。找到并复现了下面几处，都已修正；它的复现程序并入了代码（`src/review.rs`，`foldlog review …`），现在每次完整检查都运行。

| 发现 | 性质 | 修正 | 修正后的检查结果 |
| --- | --- | --- | --- |
| 同一标签的几条记录可以有相同的（期号, 序号）；回答按单元在表里的位置排出它们的次序，而一次合法的合并可以改变位置，于是“最后一条”在没有新条目时变了。Rust 与 Python 两个验证器对这种情形给出不同的次序。 | 定理说的是集合，次序没有被承诺；依赖次序的上层（取最后一条作最新值）会受影响 | 两个验证器都按（期号, 序号, 值哈希, 层）排序，次序成为集合的函数 | 反序放置的合并之后：集合相同 {r1.group(2)}，次序相同 {r1.group(3)}，最后一条改变 {r1.group(4)} |
| Python 查询验证器不检查摘要里最终多项式系数的规范编码，Rust 检查 | 两个验证器不一致；Rust 审计者会拒绝这样的摘要，所以不是伪造 | Python 补上检查 | 非规范编码的摘要：审计者接受 {r2.group(1)}，两个验证器都拒绝 |
| 跳跃证明的验证者不检查区间对齐 | 规范与实现不符；相遇引理需要对齐 | 验证者拒绝未对齐的区间 | (3,5]、(1,5] 被接受 {r3.group(1)}、{r3.group(2)}；对齐的 (4,6] 被接受 {r3.group(3)} |
| 摘要和合并证明里各有一个不使用的字段（第 0 层的树根）不受任何检查约束 | 同一个摘要有多种字节表示，影响按哈希比较摘要的用法 | 验证者要求它全为零 | 改掉该字段后：审计者接受 {r4.group(2)}，查询接受 {r4.group(3)}，改掉证明里的同名字段后接受 {r4.group(4)} |
| 潜在隐患（当前调用路径上触发不了）：合并验证的一个参数取非零值时低层单元的槽位不进入指纹；包含论证里期号列的位置按 4 个哈希分量写死；q=0 时验证者什么都接受；先做与长度有关的计算再检查长度；读者不检查摘要的层数 | 没有可用的攻击 | 分别改为：拒绝该参数的非零值；按实际分量数计算；拒绝 q=0；先检查长度；读者检查层数 | 全部检查通过 |

它另外核对了：域运算与 128 位整数运算逐一比较 {int(r5.group(1)):,} 次，不一致 {r5.group(2)} 次；对 {int(r6.group(1))} 组经过 {r6.group(2)} 种改动的（摘要, 证明），Rust 与 Python 两个验证器结论全部一致（Rust 接受其中 {r6.group(3)} 组，都是不影响结论的改动；审阅时是 40 种 560 组，层钉值加入后我补了 6 种）。修正之后，Python 验证器与 Rust 在全部导出文件上一致，最大的一份 {big} 个证明。

它指出而我没有解决的论证缺口：

- 后缀审计把同一段转录前缀在以后各期接上新的后缀。把这种用法编译成非交互证明，需要“对所有足够大的一致集合同时成立”形式的邻近间隙结论，以及一份状态恢复式的分析。前一半我在第 3 节“跨期拼接”里补写了；完整的状态恢复可靠性证明仍然没有。
- 唯一解码界以下，引理 2 的并集要对每层折叠链的候选多项式取，多一个与列表大小有关的因子；不改变结论，但没有写全。
- 它没有核对 3.7 节引用的那些唯一解码界以外的定理。
- 策略开关（是否允许后缀审计、是否启用钉值、单元里哈希分量的个数）是进程级的全局变量，验证者读取它们；部署时必须固定。

### 9.2 审阅 B：标签账本

{PART_B}### 9.3 审阅 C：数学论证

{PART_C}
### 9.4 审阅 D：重写后的标签账本

{PART_D}### 9.5 审阅 E：钉值与批量组合

{PART_E}### 9.6 独立实现的审计者

查询证明此前已有两个独立的 Python 验证器。审计者这一侧（合并论证、冲刷、折叠链审计）原先只有 Rust 一份实现。`verify_audit.py` 按第 2 节、3.7 节和 3.8 节的文字另写了一份：合并论证的等式模式（表钉值、同一挑战的幂次、混合规模的承诺）、验证者自己持有并入条目的冲刷、带层钉值的整链审计和后缀审计、共用的查询位置。`foldlog auditexport` 导出 {au.group(2)} 份转移和冲刷：未改动的 {au2.group(1)} 份，其余每份做一处改动（改一个取值、一个根、一条路径、一个钉值、交换两张表的行、把合并证明已经打开的行在链审计里再发一遍，等等）。两份实现的结论逐一相同：{au.group(3)} 份接受，{au.group(4)} 份拒绝，合并与链审计两个分项的结论也都相同。被接受的改动只有一种（{au2.group(2)} 份）：整链审计时改旧摘要里的层钉值，整链审计不读它。换一组参数（码率 1/4、折叠元数 8、4 层）重做一遍，{aup.group(2)} 份同样逐一相同。

标签账本的审计者同样另写了一份（`verify_ledger_audit.py`，按 8.2 节）：标签表的解码、日志各峰的更新、待并入表、冲刷时哪些并入哪些留下，冲刷证明交给上面的 `verify_audit.py`。`foldlog ledgerauditexport` 导出三个服务器（普通的、证明晚两期发布的、标签故意挤在同一个槽里因而冲刷后有留下位置的）共 {la.group(1)} 期的消息（{la.group(2)} 期带冲刷），另对每一期的消息各做二十几种改动（改标签表的字节、换成另一份合法编码的标签表、增删改日志块的根、改 cut、增删留下的位置、去掉或重放冲刷证明、改冲刷证明和新索引摘要里的字段），共 {la.group(3)} 份。两份实现逐一相同：未改动的消息得到相同的摘要；改动过的要么都拒绝，要么都接受并得到相同的摘要（{la.group(4)} 份，都是审计者本来就无从判断的改动：换了一个日志块的根，或换了一份同样合法的标签表，得到的摘要与服务器的不同）。格式不对的转移（多余或缺少的键、布尔值或浮点数冒充整数、大写或带空白的十六进制）{am.group(1)} 种，`verify_audit.py` 全部拒绝，没有异常。

跳跃证明（多重集论证的包含模式：匹配位各列的承诺和钉值、期号落在区间内的约束）和对单个摘要的整链审计（离线一段时间的一方在读取之前做的检查）也各有独立实现：`foldlog spanexport` 导出 {spn.group(4)} 个对齐区间上的跳跃证明和逐项改动后的共 {spn.group(2)} 份（含 3.6 节的攻击：把一个没有匹配的新单元标成已匹配），两份实现逐一相同，只有未改动的 {spn.group(3)} 份被接受；整链审计 {fau.group(2)} 份（{fau.group(3)} 份未改动的被接受，{fau.group(4)} 份被拒绝），逐一相同。至此 Rust 原型里的每一条验证路径（两种查询、转移、冲刷、账本审计者、跳跃证明、整链审计）都有一份只按文字规范写的 Python 实现与之对照。

这只说明两份实现对同一份文字的理解相同，不说明文字描述的协议是可靠的。

{SEC_F}### 9.8 审阅 G：第 3 节的证明

{PART_G}{SEC_H}{SEC_I}### 9.12 这些审阅没有确立什么

- 没有找到攻击不等于没有攻击。此前五个问题也都是在“测试全部通过”之后才发现的。
- 审阅者与我是同一类模型，可能有相同的盲点。审阅 D 找到的 Python 验证器问题就是一例：审阅 B 报告了同一类问题的一种形式，我只修了那一种形式并为它写了回归测试，测试一直通过。
- 每一轮审阅之后我都改了东西，改过的部分只有下一轮（如果有）才会看到。审阅 F 之后对代码做的修改（参数检查、摘要的结构检查、几处解析）后来被审阅 I 看过（9.11 节）；审阅 G 第三遍之后的协议改动（查询链的转录吸收层号）被它在第四遍里核对过，第四遍之后的几处措辞修改没有；审阅 H 指出问题之后的修改被它的第二遍看过（9.10 节），第二遍之后改的文字（所有者监控规则、实验条款、伪造封口的放法、几处漏掉的条件）没有人再看；审阅 I 指出问题之后的修改被它的第二遍（记作 J，9.11 节）看过，J 之后的两处代码修改（纯字典在容量拒绝前只数槽、不再先建批表；账本的冲刷被拒绝后把被尝试的标签计入留下的标签数）和 8.5 节第 11 条的改写没有人看过。审阅 G 的前三遍每一遍都在上一遍之后的修改里找出了实质问题。
- 两位审阅者（F、G）各自指出了我写的“没有问题”的证据比我说的弱：独立的 Python 审计器与 Rust“全部一致”只是因为导出的用例里没有空期；两个攻击实验量的不是最强的攻击者；一句关于小域测试的话把测试没有覆盖到的情形说成了上界。这类问题我自己的检查没有发现。
- 审阅 C 核对了论证和三篇被引论文，但没有读到 BCH+25；q=67 那一档的全部数字都依赖它。原文是我在审阅之后才读到的：式子与转述一致，但所用的定理 4.6 在原文里只有证明梗概（见 3.7 节“依据和缺口”）。层钉值是在审阅 C 之后加的：审阅 E 攻击过它的实现，没有人核对过它的论证。
- 规模、最优性和与已有工作的比较都不在审阅范围内。

"""
p = root + "/docs/FOLD_PATH_DICTIONARY_2026_11_30.md"; s = open(p).read()
block = "<!--REVIEW-->\n" + text + "<!--/REVIEW-->\n\n"
if "<!--/REVIEW-->" in s: s = re.sub(r"<!--REVIEW-->.*?<!--/REVIEW-->\n\n", lambda m: block, s, flags=re.S)
else:
    anchor = "复现命令见 `research/foldlog/README.md`"; assert s.count(anchor) == 1
    s = s.replace(anchor, block + anchor)
open(p, "w").write(s); print("review section written (%d lines)" % text.count("\n"))
