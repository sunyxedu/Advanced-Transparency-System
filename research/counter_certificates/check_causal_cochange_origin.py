"""Isolate a true early semantic issuance and authenticate a separately obtained later original source."""

import argparse
from base64 import b64decode
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace

import binary_historical_control as binary
from build_raw_gap_guest import HOST, SDK
import causal_cochange_origin as reader
from check_ct_certified_service import policy
from check_deployed_tlog_ranges import build as build_tiles
from check_extended_source_queries import questions
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import checkpoint_manifest as manifests
import cochange_checkpoint as stock
from cochange_merkle_map import EMPTY, Ref, Session
from cochange_posting_index import Archive, posting_updates
import cochange_query_batch
import cochange_resume_session as encoding
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import deployed_tlog_range as tiles
from detached_graph_read import Trust, signed_link
import external_prefix_caps as caps
import fork_checkpoint
from multihead_repair_receiver import best_transport, transport
from original_extension_indexes import build_case
import ownerless_cochange
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path
import shared_manifest_source as carry


AREA = Path('tmp/causal-cochange-origin-2026-11-23')
OLD = Path('tmp/horizon-projection-2026-11-21')
PANELS = Path('tmp/checkpoint-boundaries-2026-11-19')
NATIVE = OLD/'final-binary_issuances.bin'
SEED = stock.AREA/'approved.bin'
ENTRY = Path(__file__).resolve()


def cuts(case):
    return (16, 20) if case == 'go' else (8, 16)


def location(case):
    return AREA/(case + str(cuts(case)[-1]))


def physical(case):
    return Path('tmp/recursive-source-2026-11-20')/('source-' + case)/'2/source.receipt'


def image(program):
    return program.with_suffix('.id').read_text().strip()


def public(case):
    graph, trust, _, wasm, driver, notes = config(case)
    return graph, trust, wasm, driver, notes


def raw_prefix(case):
    example = 'go43008.json' if case == 'go' else 'sabre16.json'
    original = json.loads((PANELS/example).read_bytes())
    return [b64decode(v, validate=True) for v in original['Texts'][:cuts(case)[-1]]], original


def go_link(target, name, note, size, root, online):
    base = Path('tmp/deployed-tlog-tiles-2026-11-22')
    tool = base/'stock-tiles'
    if not tool.exists():
        tool = build_tiles(base)
    tile_dir = target/'sdk-tiles'; tile_dir.mkdir(exist_ok=True)
    store = tiles.Cache(tiles.Store(target/'untrusted-tiles', online))
    domain, wire, charge = tiles.bootstrap(store, tool, note, size, root, tile_dir)
    (target/(name + '.proof')).write_bytes(wire)
    (target/(name + '.json')).write_text(json.dumps(domain, indent=2) + '\n')
    return [bytes.fromhex(h) for h in domain['Proof']]


def early_link(case, tree, example, online):
    size, raw_root = tree.count, tree.root()
    if case == 'sabre':
        require(len(example['Texts']) == size, 'wrong independent earlier CT raw capture')
        links = [[b64decode(v, validate=True) for v in example.get(key, ())] for key in ('ToHead', 'ToPinned', 'AfterPinned')]
        return [example['SignedHead'], size, raw_root, [], *links]
    early_note = b64decode(example['SignedHead'], validate=True)
    proof = go_link(location(case), 'old-raw-origin', early_note, size, raw_root, online)
    return [early_note, size, raw_root, [], proof, [], []]


def old_material(case, online=False):
    _, trust, wasm, driver, notes = public(case); directory = location(case); directory.mkdir(parents=True, exist_ok=True)
    raw, example = raw_prefix(case); tree = Directory(TreeHash, True)
    for row in raw: tree.append_leaf(TreeHash.leaf(row))
    require(sha256(wasm.read_bytes()).digest() == trust.policy, 'wrong governed mapper')
    dates = cuts(case); original = binary.Archive(trust.rules(), trust, tree, raw)
    start = 0; chain = fork_checkpoint.EMPTY_CHAIN; frames = []
    with policy(driver, wasm, trust.policy) as project:
        for n in dates:
            batch = raw[start:n]; labels = project(batch); manifest, _ = manifests.make(trust.policy, start, batch, labels)
            finish = fork_checkpoint.append(chain, manifest.statement())
            original.append(SimpleNamespace(before=chain, after=finish, journal=manifest.statement()), batch, labels)
            frames.append(manifest); start = n; chain = finish
    expected_source = fork_checkpoint.source_journal(trust.policy, start, len(dates), chain)
    require(verified_journal(HOST, trust.raw_image.hex(), physical(case)) == expected_source,
            'held standalone original WASM receipt has a different terminal')
    signed = early_link(case, tree, example, online)
    signed_link(trust.origin, signed, original.states[-1].state, notes)
    job, statement = original.job()
    for file, value in [('original.input',job), ('original.expected',statement), ('original.normalized',carry.encode(frames)),
                        ('early.signature',caps.encode(signed))]:
        (directory/file).write_bytes(value)
    return trust, original, frames, statement, signed


def seed_job(case, native_statement, native, frames, trust):
    directory = location(case); authority = bytes.fromhex(image(NATIVE)); learned = Archive(trust.policy, trust.rules().scope)
    history = Directory(TreeHash, True); job = BytesIO()
    job.write(b'CCroot01' + authority + trust.policy + native_statement + pack('>I', len(frames)))
    def shape(ref):
        if ref != EMPTY:
            left, _, _, right = learned.nodes[ref]; job.write(pack('>I', left.count)); shape(left); shape(right)
    for epoch, manifest in enumerate(frames, 1):
        learned.append(manifest); state = learned.states[-1]; actual = native.states[epoch]
        entries = list(stock.native_map(native.native[epoch]))
        job.write(actual.state.encode() + actual.vm + pack('>I',len(entries)))
        for key, head in entries: job.write(key.to_bytes(32,'big') + head.encode()[1:])
        shape(state.owners)
        for _, sub in Session(store=learned.nodes).enumerate(state.groups): shape(Ref.read(sub))
        shape(state.groups); history.append_leaf(stock.seal_leaf(epoch, state))
    claim = b'CCseal01' + authority + sha256(native_statement).digest() + trust.policy + trust.rules().scope + pack('>Q',len(frames)) + history.root()
    (directory/'cohort.input').write_bytes(job.getvalue()); (directory/'cohort.expected').write_bytes(claim)
    return learned, history


def guest(case, which, mode):
    directory = location(case)
    trust, original, frames, original_journal, signed = old_material(case)
    if which == 'original': program, parent = NATIVE, physical(case)
    else:
        program, parent = SEED, directory/'original.receipt'
        require(verified_journal(HOST, image(NATIVE), parent) == original_journal, 'wrong independently sealed parent')
        seed_job(case, original_journal, original, frames, trust)
    stem = directory/which; inp = stem.with_suffix('.input'); expected = stem.with_suffix('.expected').read_bytes()
    receipt = stem.with_suffix('.receipt'); env = dict(os.environ, RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'), RAYON_NUM_THREADS='8')
    env.pop('RISC0_DEV_MODE', None)
    if mode == 'prove' and receipt.exists():
        require(verified_journal(HOST, image(program), receipt) == expected, 'existing source receipt changed'); return
    fresh = stem.with_suffix('.pending' if mode == 'prove' else '.executed'); start = perf_counter()
    args = [HOST, mode, program, inp, fresh] + (['succinct'] if mode == 'prove' else []) + [parent]
    out = subprocess.run(args, env=env, capture_output=True, check=True)
    if mode == 'prove':
        require(verified_journal(HOST, image(program), fresh) == expected, 'stock source proof output mismatch')
        fresh.replace(receipt); stem.with_suffix('.verified').write_bytes(expected)
    else: require(fresh.read_bytes() == expected, 'stock source execution output mismatch')
    result = dict(action=mode, guest=which, stock=out.stdout.decode().strip(), seconds=perf_counter()-start,
                  image=image(program), parent_sha256=sha256(parent.read_bytes()).hexdigest(),
                  statement_sha256=sha256(expected).hexdigest(), terminal_size=original.states[-1].state.size)
    stem.with_suffix('.'+mode+'.json').write_text(json.dumps(result, indent=2) + '\n'); print(json.dumps(result),flush=True)


def cold(role, epoch, size):
    trust = Trust(*caps.decode(Path('trust').read_bytes()))
    programs = Path('programs').read_text().splitlines()
    native_image, seed_image = programs[:2]
    host, go = Path('stock-host').resolve(), Path('go-note').resolve()
    message = caps.encode(transport(Path('message').read_bytes()))
    if role == 'begin':
        return reader.begin(trust, native_image, seed_image, host, go, epoch, size, message)
    held = Path('old').read_bytes(); pin = Path('held-digest').read_bytes(); qs = caps.decode(Path('request').read_bytes())
    if role == 'native':
        answers, work = reader.resume_native(trust, native_image, host, go, pin, held, qs, message)
    elif role == 'sealed':
        answers, work = reader.resume_sealed(trust, native_image, seed_image, programs[2], host, go, pin, held, qs, message)
    else:
        answers, work = reader.resume(trust, native_image, host, go, pin, held, qs, message)
    return caps.encode([work, sha256(caps.encode(answers)).digest()])


def detached(case, role, packet, *, held=None, qs=None):
    # Each stage has its own input directory. Neither the prior stage's files nor the publisher's archive is a symlink here.
    directory = location(case); graph, _, _, _, go = public(case)
    with TemporaryDirectory() as tmp:
        dest = Path(tmp)
        for name, path in [('trust',graph/'trust'),('stock-host',HOST),('go-note',go)]:
            (dest/name).symlink_to(path.resolve())
        programs = [image(NATIVE), image(SEED)]
        if role == 'sealed':
            programs.append((stock.AREA/'continuation.id').read_text().strip())
        (dest/'programs').write_text('\n'.join(programs)+'\n')
        wire, codec = best_transport(packet); (dest/'message').write_bytes(wire)
        if held is not None:
            (dest/'old').write_bytes(held); (dest/'held-digest').write_bytes(sha256(held).digest())
            (dest/'request').write_bytes(caps.encode(qs))
        run = subprocess.run([sys.executable,ENTRY,'read',case,'--role',role],cwd=dest,capture_output=True)
        require(run.returncode == 0, run.stderr.decode(errors='replace'))
        return run.stdout, len(wire), codec


def sequential(case, online=False):
    from check_extended_source_queries import native as native_response, cold as native_read
    trust, old, early_frames, old_journal, signed_old = old_material(case, online)
    prefix = location(case); epoch = len(early_frames); n = cuts(case)[-1]
    learned, hist = seed_job(case, old_journal, old, early_frames, trust)
    early = learned.states[-1]; encoded = encoding.body(early)
    opening = inclusion_path(hist.at(epoch), epoch-1)
    original_packet = [b'CHcarry1', physical(case).read_bytes(), signed_old, carry.encode(early_frames)]
    held, early_bytes, early_codec = detached(case, 'begin', original_packet)
    report = dict(early_original_raw=early.size, early_origin_epoch=epoch, independent_original=physical(case).as_posix(),
                  carry_bytes=len(original_packet[1]), early_carry_wire=early_bytes, early_carry_codec=early_codec,
                  initial_history_root=hist.root().hex(), held_bytes=len(held), held_digest=sha256(held).hexdigest())
    if (prefix/'cohort.receipt').exists():
        early_package = [b'CHseed01', (prefix/'cohort.receipt').read_bytes(), old_journal, signed_old, encoded, opening]
        second, length, codec = detached(case,'begin',early_package)
        require(second == held, 'original small raw and separately sealed small index give different retained anchors')
        report.update(early_sealed_wire=length, early_sealed_codec=codec, early_sealed_bytes=len(early_package[1]),
                      early_sealed_sha256=sha256(early_package[1]).hexdigest(), early_bi_journal_sha256=sha256(old_journal).hexdigest())
    # From this point on the detached later inspector is given a successor it has never used before.
    end = 144 if case == 'go' else 464
    s = build_case(case,end)
    if case == 'sabre':
        t0, t1 = signed_old[0]['timestamp'], s.signature[0]['timestamp']
        require(t1 > t0 and signed_old[0]['tree_head_signature'] != s.signature[0]['tree_head_signature'],
                'these observed CT heads were not signed independently at increasing timestamps')
        report.update(early_ct_signed_timestamp_ms=t0, later_ct_signed_timestamp_ms=t1)
    late_receipt = s.receipts['ordinary'].read_bytes()
    late_journal = verified_journal(HOST, image(NATIVE), s.receipts['ordinary'])
    require(late_journal != old_journal, 'later application journal must independently advance')
    last = s.sources['ordinary'][1]
    old_oper_n, old_oper_h = signed_link(trust.origin, signed_old, old.states[-1].state, s.notes)
    op = go_link(prefix,'operator-extension',s.signature[0],old_oper_n,old_oper_h,online) if case == 'go' else []
    endpoints = [op, list(consistency_path(s.ordinary.directory.at(last.index),epoch)), list(consistency_path(s.tree.at(end),n))]
    new_frames = carry.from_binary_job(trust,s.ordinary.job()[0]); require(tuple(early_frames) == new_frames[:epoch], 'original releases changed')
    tail = ownerless_cochange.Archive(early, learned.nodes, learned.membership, learned.peaks)
    phases = []; tail_history = Directory(TreeHash, True)
    from cochange_step_certificate import tail_leaf
    from cochange_sealed_session import state_wire
    for manifest in new_frames[epoch:]:
        proof, _ = tail.append(manifest, posting_updates(learned.postings,manifest.rows))
        phases.append([carry.encode([manifest]),proof]); tail_history.append_leaf(tail_leaf(tail.latest))
    qs = [*questions(s,'ordinary',False), *questions(s,'ordinary',True)]
    truth = sha256(caps.encode(wanted(s,qs))).digest()
    selected = sorted({q[0] for q in qs} | {epoch,last.index}); views = {i:s.views['ordinary'][i] for i in selected}
    proof = cochange_query_batch.build(s,tail,tail.latest,views,qs)
    native_views = s.catalogues['ordinary'].prove(selected)
    later = [b'CHgrow01',late_receipt,s.signature,endpoints,native_views,phases,proof]
    answer, length, codec = detached(case,'transition',later,held=held,qs=qs)
    stats, got = caps.decode(answer);require(got == truth,'sparse subsequent transitions lost authentic original answers')
    report.update(later=stats, later_semantic_journal_sha256=sha256(late_journal).hexdigest(), later_native_receipt_sha256=sha256(late_receipt).hexdigest(),
                  sparse_transition_wire=length, sparse_transition_codec=codec, requests=len(qs), original_result_sha256=truth.hex(),
                  cumulative_operator_consistency=[v.hex() for v in op], raw_positions_returned=sum(map(len,wanted(s,qs))))
    source_message = native_response(s,'ordinary',qs)
    require(sha256(caps.encode(native_read(s,'ordinary',qs,source_message))).digest() == truth, 'native strong baseline differs')
    report['independent_direct_native_wire'] = len(best_transport(source_message)[0])
    extra_views = None if {epoch, last.index} <= {q[0] for q in qs} else native_views
    ordinary = [b'CHplain1',late_receipt,s.signature,endpoints,extra_views,source_message[3]]
    check, size, method = detached(case,'native',ordinary,held=held,qs=qs)
    require(caps.decode(check)[1] == truth, 'original joint proof differs after checking the same temporal consistency')
    report.update(matched_original_successor_wire=size, matched_original_successor_codec=method)
    if case == 'go':
        successor_receipt = (stock.AREA/'go20-144/continued.receipt').read_bytes()
        sealed = [b'CHlater1',successor_receipt,late_journal,s.signature,endpoints,native_views,state_wire(tail.latest),
                  inclusion_path(tail_history.at(tail_history.count),tail_history.count-1),proof]
        answer, length, codec = detached(case,'sealed',sealed,held=held,qs=qs); work, digest = caps.decode(answer)
        require(digest == truth and work['learned'] == stats['learned'], 'sealed causal transition differs from explicit original transitions')
        report.update(sealed_result=work, sealed_later_wire=length, sealed_later_codec=codec, tail_receipt_sha256=sha256(successor_receipt).hexdigest())
    def reject(name, action):
        try: action()
        except (ValueError, AssertionError): report.setdefault('rejections',[]).append(name); return
        raise AssertionError('accepted invalid '+name)
    def attempt(payload): return reader.resume(trust,image(NATIVE),HOST,s.notes,sha256(held).digest(),held,qs,caps.encode(payload))
    # Each of the three separately paid consistency links must authenticate its own rooted tree.
    for i in range(3):
        spoiled=list(endpoints); path=list(spoiled[i]); spoiled[i] = [bytes(32), *path[1:]] if path else [bytes(32)]
        changed=later.copy();changed[3]=spoiled;reject(['operator fork','publication fork','original raw fork'][i],lambda:attempt(changed))
    bad=original_packet.copy();bad[1]=(Path('tmp/large-original-source-2026-11-22')/case/str(end)/'published'/str(last.index)/'source.receipt').read_bytes()
    reject('late genuine source supplied too early',lambda:reader.begin(trust,image(NATIVE),image(SEED),HOST,s.notes,epoch,n,caps.encode(bad)))
    if case == 'go':
        retro=[b'CHseed01',(stock.AREA/'go20/cohort.receipt').read_bytes(),late_journal,s.signature,encoded,opening]
        reject('a retrospective old opening cannot start a causal client',lambda:reader.begin(trust,image(NATIVE),image(SEED),HOST,s.notes,epoch,n,caps.encode(retro)))
        false=caps.decode(held);false[7]=bytes(32);false=caps.encode(false)
        reject('unequal protected history at two origins',lambda:reader.resume_sealed(trust,image(NATIVE),image(SEED),image(stock.AREA/'continuation.bin'),
               HOST,s.notes,sha256(false).digest(),false,qs,caps.encode(sealed)))
    (prefix/'sequential.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)


def inventory(case):
    directory = location(case); directory.mkdir(parents=True, exist_ok=True)
    graph, trust, _, _, notes = public(case)
    extended = Path('tmp/large-original-source-2026-11-22')/case
    sizes = (16,20,128,144) if case == 'go' else (8,16,56,128,256,464)
    result = []
    for epoch, n in enumerate(sizes,1):
        root = Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(epoch) if n <= 128 else extended/str(n)/'published'/str(epoch)
        receipt = root/'source.receipt'; j = verified_journal(HOST,trust.raw_image.hex(),receipt)
        require(j[:40] == b'CPCARRY1'+trust.policy and j[40:52] == pack('>QI',n,epoch) and len(j) == 84,
                'standalone original raw receipt has a different horizon')
        row = dict(epoch=epoch, rows=n, raw_image=trust.raw_image.hex(), source=receipt.as_posix(),
                   source_sha256=sha256(receipt.read_bytes()).hexdigest(), carry_chain=j[-32:].hex())
        bi = None
        if n == cuts(case)[-1] and (directory/'original.receipt').exists():
            bi = directory/'original.receipt'; sig = caps.decode((directory/'early.signature').read_bytes())
        elif n == 128:
            bi = graph/'final-control/ordinary.receipt'; sig = caps.decode((graph/'signed-head').read_bytes())
        elif n > 128:
            bi = extended/str(n)/'indexes/ordinary.receipt'; sig = caps.decode((extended/str(n)/'signed').read_bytes())
        if bi is not None:
            source = binary.verify_source(trust,image(NATIVE),[bi],HOST,sig,notes)
            require((source[1].index, source[1].state.size, source[1].vm) == (epoch,n,j[-32:]), 'separate BI and WASM terminals differ')
            row.update(native=bi.as_posix(), native_sha256=sha256(bi.read_bytes()).hexdigest(), raw_operator_size=source[2])
        result.append(row)
    folder = graph.parent/case; distinct = Trust(*caps.decode((folder/'trust').read_bytes())); oldid = (OLD/'binary.id').read_text().strip()
    oldfile = folder/'ordinary/binary.receipt'; sig = caps.decode((folder/'signed-head').read_bytes())
    legacy = binary.verify_source(distinct,oldid,[oldfile],HOST,sig,notes)
    require(legacy[1].state.size == cuts(case)[-1] and distinct.parts[2] == 0 and distinct.rules().scope != trust.rules().scope,
            'the independently signed legacy comparison has a different raw extent or unexpected shared scope')
    report = dict(cumulative_mode=2, approved_bi=image(NATIVE), independent_prefixes=result,
                  separately_authorized_mode0=dict(size=legacy[1].state.size, issuer=oldid, path=oldfile.as_posix(),
                                                   scope=distinct.rules().scope.hex(), raw_image=distinct.raw_image.hex()))
    (directory/'original-inventory.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('operation',choices=('prepare','execute','prove','sequential','read','inventory'))
    p.add_argument('case',choices=('go','sabre'));p.add_argument('--guest',choices=('original','cohort'),default='original')
    p.add_argument('--role',choices=('begin','transition','sealed','native'));p.add_argument('--online',action='store_true');a=p.parse_args()
    if a.operation == 'read': sys.stdout.buffer.write(cold(a.role,len(cuts(a.case)),cuts(a.case)[-1]))
    elif a.operation == 'sequential': sequential(a.case,a.online)
    elif a.operation == 'inventory': inventory(a.case)
    elif a.operation == 'prepare': old_material(a.case,a.online)
    else: guest(a.case,a.guest,a.operation)
