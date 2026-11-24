"""Embed the unrestricted old-sibling disclosure family in signed VIndex and a synthetic checksum log."""

import argparse
from base64 import b64decode, b64encode
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
import os
from pathlib import Path
import resource
from shutil import copyfile, which
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_vindex_numeric_windows import build
from ct_cold_disclosure import TreeHash
import external_prefix_caps as cbor
from native_archive_orbit import bottom_levels, boundaries, coded_lower, diagonal, harvest_depth, realize, reverse_bits, weights, worst
from native_signed_archive import Issued, Provider, layout, temporal, unpack_proof
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import Page, fold

HERE = Path(__file__).resolve().parent
BASE = Path('tmp/native-signed-orbit-2026-11-24')
ORIGIN = 'local.example/synthetic-sumdb-input'
ABSENT = '!'


def tools(base):
    work = base / 'build'
    native = build(work)
    go = Path.home() / 'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    for name, source in [('raw-issuer', 'native_hard_input.go.in'), ('offline', 'vindex_multipage_reverify.go.in')]:
        folder = work / (name + '-cmd')
        folder.mkdir(exist_ok=True)
        copyfile(HERE / source, folder / 'main.go')
        subprocess.run([go if go.exists() else which('go') or '/usr/local/go/bin/go', 'build', '-mod=mod', '-p', '3',
                        '-o', name, './'+folder.name], cwd=work, check=True)
    return native.resolve(), (work/'raw-issuer').resolve(), (work/'offline').resolve()


def elapsed(call):
    start = perf_counter()
    ticks = process_time()
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    value = call()
    z = resource.getrusage(resource.RUSAGE_CHILDREN)
    return value, dict(wall_s=perf_counter()-start, cpu_s=process_time()-ticks+z.ru_utime+z.ru_stime-r.ru_utime-r.ru_stime)


def generate(base, height, issuer):
    keys, _ = layout(height)
    d = len(keys)
    sequence = [*range(d), *([reverse_bits(t, height) for t in range(d)] * 4)]
    # Four updates following birth: one warm-up cycle, two sampled cycles, one terminal overwrite.
    visits = Counter()
    items = []
    for slot in sequence:
        items.append(dict(Name=keys[slot].decode(), Version=visits[slot]))
        visits[slot] += 1
    record = json.loads(subprocess.check_output([issuer], input=json.dumps(dict(Items=items)).encode()))
    public = base / 'input.key'
    public.write_text(record['Public'])
    note = b64decode(record['Note'], validate=True)
    (base / 'input.note').write_bytes(note)
    check = json.loads(subprocess.check_output([issuer, 'verify', public], input=note))
    rows = [b64decode(row, validate=True) for row in record['Rows']]
    require(check['Origin'] == ORIGIN and check['Size'] == len(rows) == 5*d and check['Hash'] == record['Raw'],
            'unbound local input root')
    _, trust, _, wasm, driver, _ = config('go')
    def observe():
        labels = []
        with policy(driver, wasm, trust.policy) as project:
            for p in range(0, len(rows), 64):
                labels.extend(project(rows[p:p+64]))
        return labels
    labels, clock = elapsed(observe)
    table = {key: i for i, key in enumerate(keys)}
    require(all(tuple(row) == (keys[slot],) for row,slot in zip(labels, sequence, strict=True)),
            'approved persistent original WASM did not emit exactly the intended native name')
    slots = [table[row[0]] for row in labels]
    raw = Directory(TreeHash, True)
    for row in rows:
        raw.append_leaf(TreeHash.leaf(row))
    require(raw.root() == b64decode(check['Hash'], validate=True), 'raw record sequence diverged from the signed log')
    (base / 'rows.cbor').write_bytes(cbor.encode(rows))
    return rows, slots, raw, wasm, clock


def plan(height, b, k, budget):
    d = 1 << height
    epochs = 2*d//b
    writes = 2*d
    lower, width, depth = coded_lower(height, b, k, budget, epochs)
    require(width > 0, 'choose a nontrivial native lower-bound sample')
    # Keep the largest fixed seed group among tied oracle lower bounds, then check its full genuine paths.
    queries = defaultdict(list)
    for stop, chosen, wanted in diagonal(height,b,k,epochs,width=width):
        queries[d+stop+1].append(('diagonal', tuple(sorted(chosen)), tuple(wanted)))
    bottom = bottom_levels(d,k,budget)
    max_work, profile = worst(weights(height, bottom), k, exact=True)
    queries[3*d].append(('worst-bottom', realize(profile), ()))
    require(height <= 12, 'finite entire-layer comparator is bounded to 12 levels')
    options = []
    for n in range(height):
        for layers in combinations(range(1, height), n):
            maximum, case = worst(weights(height, layers), k, exact=True)
            if maximum <= budget:
                options.append((sum(min(b, d >> j) for j in layers), maximum, layers, case))
    price, maximum, layers, case = min(options)
    queries[3*d].append(('worst-best-layers', realize(case), ()))
    return queries, bottom, dict(epochs=epochs, updates=writes, k=k, budget=budget, harvest_width=width,
                                 best_whole_levels=list(layers), best_layer_words_per_epoch=price,
                                 worst_extra_best_layers=maximum,
                                 harvest_depth=depth, lower_words=lower, worst_extra_bottom=max_work)


def scope_fields(binding):
    head, note = binding.split(b'\n\n', 1)
    words = head.splitlines()
    require(words[0] == b'c2sp.org/tlog-proof@v1', 'wrong output chronology proof')
    native = b64decode(words[1].removeprefix(b'extra '), validate=True)
    fields = native.splitlines()
    require(fields[0] == b'c2sp.org/tlog-vindex-state@v1' and fields[1] == b'input-origin '+ORIGIN.encode()
            and fields[2] == b'from 0', 'operator bound a different source')
    return (int(fields[3].removeprefix(b'input-size ')), b64decode(fields[4].removeprefix(b'input-root '), validate=True),
            b64decode(fields[5].removeprefix(b'mpt-root '), validate=True))


def audit_output_prefixes(reported):
    """Check every already signature-verified output head against one authentic append order."""
    ledger = Directory(TreeHash, True)
    for serial, published in enumerate(reported,1):
        row = next(iter(published['Windows'].values()))
        binding = b64decode(row['Keys'],validate=True).split(b'\n\n',1)[1]
        proof, signed = binding.split(b'\n\n',1)
        parts = proof.splitlines()
        require(parts[2] == f'index {serial-1}'.encode(),'wrong original output issuance index')
        statement = b64decode(parts[1].removeprefix(b'extra '), validate=True)
        ledger.append_leaf(TreeHash.leaf(statement))
        name, size, root = signed.splitlines()[:3]
        require(name == b'local.example/vindex-numeric-control' and int(size) == serial and
                ledger.root() == b64decode(root,validate=True), 'one of the old signed output scopes forked')
    return dict(issues=ledger.count,final_root=ledger.root().hex())


def calendar(base, height, b, k, budget, inputs, binaries):
    rows, slots, raw, wasm, mapper_clock = inputs
    native, issuer, verifier = binaries
    folder = base / ('batch'+str(b));folder.mkdir(parents=True, exist_ok=True)
    keys, bits = layout(height);d = len(keys)
    asks, bottom, detail = plan(height, b,k,budget)
    dates = [d,2*d,*range(2*d+b,4*d+1,b),5*d]
    old = Issued(height)
    frames = []
    phase = defaultdict(Counter)
    at=0
    for end in dates:
        before = old.stats.copy()
        m, r = old.append(rows[at:end], slots[at:end])
        stage = 'birth' if end == d else 'warm' if end == 2*d else 'cooldown' if end == 5*d else 'measured'
        phase[stage].update(old.stats-before)
        selected = {0}
        selected.update(slot for _, wanted, _ in asks.get(end,()) for slot in wanted)
        queries = [dict(Key=keys[i].decode(), Endpoint=keys[i].decode(), Windows=True) for i in sorted(selected)]
        if end in (d, 3*d, 5*d):
            queries.append(dict(Key=ABSENT, Endpoint=keys[0].decode(), Windows=True))
        frames.append(dict(Rows=[b64encode(row).decode() for row in rows[at:end]], Queries=queries, Map=m.hex(), Raw=r.hex()))
        require(r == raw.at(end).root, 'local input prefix changed during native publication')
        at=end
    input_data = json.dumps(dict(Origin=ORIGIN, Frames=frames)).encode()
    pub = (folder / 'output.key').resolve()
    with TemporaryDirectory(dir=folder) as tmp:
        def run():
            return subprocess.check_output([native, wasm.resolve(), Path(tmp).resolve()], input=input_data,
                                           env=dict(os.environ,VINDEX_TEST_OUTPUT_VKEY=str(pub)))
        response, issuance = elapsed(run)
    reported = json.loads(response)
    pins = [dict(Size=e, Map=f['Map'], Raw=f['Raw']) for e, f in zip(dates, frames, strict=True)]
    with TemporaryDirectory(dir=folder) as tmp:
        pin = Path(tmp)/'pins'; pin.write_text(json.dumps(pins))
        stock = json.loads(subprocess.check_output([verifier, pub, pin.resolve(), ORIGIN], input=response))
    from public_repair_service import wire
    (folder / 'stock.wire').write_bytes(wire(reported))
    (folder / 'requests.cbor').write_bytes(cbor.encode([[e,kind,list(sel)] for e,groups in asks.items() for kind,sel,_ in groups]))
    primitive = cbor.encode(old.leaf_tape())
    (folder / 'primitive.cbor').write_bytes(primitive)
    archives = {}
    for name, levels in [('full',tuple(range(1,height))),('bottom',bottom),('best-layers',detail['best_whole_levels']),('zero',())]:
        packed = old.interior_tape(levels)
        encoded = cbor.encode(packed)
        (folder/(name+'.cbor')).write_bytes(encoded)
        by_phase = Counter()
        for j in levels:
            for hist in old.hist[j]:
                for e, _, _ in hist:
                    stage = 'birth' if e == d else 'warm' if e == 2*d else 'cooldown' if e == 5*d else 'measured'
                    by_phase[stage] += 1
        archives[name] = dict(levels=list(levels), proper_words=dict(by_phase), archive_bytes_with_dates=len(encoded))
    jobs = []
    sampled = set()
    warm_words = 0
    for actual,q in zip(reported,pins,strict=True):
        end = q['Size']
        require((actual['Map'], actual['Raw'], actual['Size']) == (q['Map'],q['Raw'],end), 'local native issuer differed')
        for kind, select, targets in asks.get(end,()):
            roots, pages, proof, common = [], [], [], None
            for slot in select:
                name=keys[slot]
                stockrow = actual['Windows'][name.decode()]
                packet, binding = b64decode(stockrow['Keys'],validate=True).split(b'\n\n',1)
                require(common is None or common==binding,'split operator scope')
                common=binding
                lines=packet.splitlines()
                actual_key,val=lines[2].split(b' ')
                require(actual_key==name and lines[0]==b'c2sp.org/tlog-vindex-keys@v1','unexpected original key')
                roots.append(b64decode(val,validate=True));proof.append(b64decode(lines[1][6:],validate=True))
                pagewire=[b64decode(v,validate=True) for v in stockrow['Pages']]
                require(len(pagewire)==1,'fixture requires one complete true values page per selected module')
                page=Page.parse(pagewire[0],0,end)
                require(not page.preceding and fold(page.frontier(page.end)[0]) == roots[-1],
                        'signed point and position proof disagree')
                require(tuple(page.positions)==tuple(p for p in old.posts[slot] if p<end),'missing mapped history')
                pages.append(page.positions)
            require(scope_fields(common)==(end,raw.at(end).root,bytes.fromhex(q['Map'])),'scope/retained root mismatch')
            for j, i, when in targets:
                _, hv, birth = temporal(old.hist[j][i],end)
                require(birth==d+when and hv not in sampled,'incorrect or repeated raw-position-labeled victim')
                sampled.add(hv)
                warm_words += birth < 2*d
            jobs.append((kind,end,select,tuple(roots),tuple(proof),common,tuple(pages)))
    require(len(sampled)==detail['harvest_depth']*detail['updates'],'missing independent native operands')
    reverse = set()
    free_calls = Counter()
    for kind, end, select, _, _, _, _ in reversed(jobs):
        if kind != 'diagonal':
            continue
        active = set(select)
        for j in range(1, height+1):
            active = {v // 2 for v in active}
            for i in active:
                value = temporal(old.hist[j][i], end)[1]
                if value in sampled:
                    require(value in reverse, 'free on-path output needed before the matching later disclosure')
                    free_calls['already_recovered_target'] += 1
                else:
                    free_calls['conditioned_nontarget'] += 1
        for j, i in boundaries(height, select):
            value = temporal(old.hist[j][i], end)[1]
            if value in sampled:
                reverse.add(value)
    require(reverse == sampled, 'reverse transcript failed to recover all designated native words')
    detail['victims_already_at_warm_boundary'] = warm_words
    detail['lower_words_if_full_warm_snapshot_given'] = detail['lower_words'] - warm_words
    proper = [v for j in range(1,height) for row in old.hist[j] for _,v,_ in row]
    require(len(set(proper)) == len(proper), 'distinct actual proper versions unexpectedly alias')
    public = {v for row in old.hist[0] for _,h,vv,_ in row for v in (h,vv)}
    public.update(bytes.fromhex(x[k]) for x in pins for k in ('Map','Raw'))
    require(sampled.isdisjoint(public), 'target native operand already disclosed in a public root or primitive')
    stats = dict(shape=dict(D=d,height=height,split_bits=bits[1:],warm_records=2*d,measurement_records=2*d,cooldown_records=d),
                 theorem=detail, reversed_standard_client=free_calls, local_input_origin=ORIGIN, approved_wasm_sha256=sha256(wasm.read_bytes()).hexdigest(),
                 input_records=len(rows), input_bytes=sum(map(len,rows)), primitive_tape_bytes=len(primitive),
                 root_catalogue_digest_words=len(dates), expected_native_victims=len(sampled), stock_reverified=stock,
                 mapper_calls=len(rows), continuous_mapper=mapper_clock, stock_rerun=issuance, native_hash_by_phase=phase,
                 output_public_key_sha256=sha256(pub.read_bytes()).hexdigest(), signed_output_history=audit_output_prefixes(reported),
                 storage=archives)
    return folder, old, jobs, stats


def hashes(data):
    require(type(data) is bytes and len(data) % 32 == 0, 'partial native digest')
    return tuple(data[i:i+32] for i in range(0,len(data),32))


def raw_sides(cut, positions, rows):
    from ct_cold_disclosure import visit
    sides = []
    def hidden(a,n):
        v = cut.subroot(a,n)
        sides.append(v)
        return v
    actual = visit(cut.n, [(p,p+1) for p in positions], hidden, lambda p: TreeHash.leaf(rows[p]), TreeHash.join)
    require(actual == cut.root, 'wrong source leaf membership')
    return b''.join(sides)


def service_packet(note, raw, rows, end, pages, sides, binding):
    from public_repair_service import wire
    from rfc_catalog_query import consistency_path
    positions = sorted({p for items in pages for p in items})
    bodies = [rows[p] for p in positions]
    proof = raw_sides(raw.at(end), positions, rows)
    link = b''.join(consistency_path(raw.at(len(rows)),end))
    return wire([b'ORhard01',note,binding,b''.join(sides),pages,bodies,proof,link]), len(proof)//32, len(link)//32


def read_packet(keys, bits, request, packet, terminal):
    from public_repair_service import unwire
    from rfc_catalog_query import verify_consistency
    from vindex_history import HEADER, verify_raw_records, uint
    end, selected, expected_raw, expected_map = request
    tag, note, binding, sides, lists, bodies, rawproof, link = unwire(packet)
    terminal_note, size, signedroot = terminal
    require(tag == b'ORhard01' and terminal_note == note, 'different original signed input')
    sb, rb, mb = scope_fields(binding)
    require(sb == end and rb == expected_raw and mb == expected_map, 'different held historical scope')
    verify_consistency(end, size, rb, signedroot, hashes(link))
    require(len(selected) == len(lists) and all(row and all(uint(v) and v<end for v in row) and
            all(a<b for a,b in zip(row,row[1:])) for row in lists), 'invalid historical positions')
    pages = []
    values = []
    for row in lists:
        body = HEADER + b'\npreceding 0\n\n' + b''.join(str(p).encode()+b'\n' for p in row)
        page = Page.parse(body, 0, end)
        values.append(fold(page.frontier(page.end)[0]))
        pages.append(body)
    root, paths, client = unpack_proof(keys,bits,selected,values,hashes(sides))
    require(root==mb,'different original native root')
    ps = tuple(sorted({p for row in lists for p in row}))
    records = verify_raw_records(end, rb, ps, tuple(bodies), hashes(rawproof))
    contents = dict(records)
    points = {}
    for i, value, path, page in zip(selected,values,paths,pages,strict=True):
        name = keys[i]
        point = b'c2sp.org/tlog-vindex-keys@v1\nproof '+b64encode(path)+b'\n'+name+b' '+b64encode(value)+b'\n\n'+binding
        points[name.decode()] = dict(Keys=b64encode(point).decode(), Pages=[b64encode(page).decode()])
    answer = tuple(tuple((p, contents[p]) for p in row) for row in lists)
    return dict(Size=end,Raw=rb.hex(),Map=mb.hex(),Windows=points), answer, client


def detached(height, folder, input_key, output_key, issuer, offline):
    """No raw corpus, old posting array, hidden native archive, or publisher process is needed here."""
    from public_repair_service import unwire
    requests = cbor.decode((folder/'held.cbor').read_bytes())
    packets = cbor.decode((folder/'packets.cbor').read_bytes())
    require(len(requests)==len(packets) and requests,'empty or truncated independent query calendar')
    note = unwire(packets[0])[1]
    signed = json.loads(subprocess.check_output([issuer,'verify',input_key],input=note))
    require(signed['Origin']==ORIGIN,'different pinned local input authority')
    terminal = note, signed['Size'], b64decode(signed['Hash'],validate=True)
    keys,bits=layout(height)
    frames=[];pins=[];checks=[];calls=0
    for req,packet in zip(requests,packets,strict=True):
        frame, answer, used = read_packet(keys,bits,req,packet,terminal)
        frames.append(frame);pins.append({k:frame[k] for k in ('Size','Map','Raw')})
        checks.append(sha256(cbor.encode(answer)).digest())
        calls+=used
    # Check every regenerated old /keys and /values verbatim via the stock Go verification API
    # and its separately pinned output operator. The raw input note was verified independently above.
    with TemporaryDirectory() as td:
        scopes=Path(td)/'scopes';scopes.write_text(json.dumps(pins))
        native=json.loads(subprocess.check_output([offline,output_key,scopes,ORIGIN],input=json.dumps(frames).encode(),cwd=td))
    return dict(answers=sha256(b''.join(checks)).hexdigest(),transactions=len(checks),client_native_joins=calls,
                verified_stock=native)


def prepare_queries(folder, old, jobs, stats, inputs, binaries, core):
    from public_repair_service import wire, unwire
    rows, _, raw, _, _ = inputs
    _, issuer, offline = binaries
    keys,bits = old.keys,old.bits
    requests, packets, expected = [], [], []
    rep = {}
    for name in ('full','bottom','best-layers','zero'):
        provider = Provider(old.h,cbor.decode((folder/'primitive.cbor').read_bytes()),cbor.decode((folder/(name+'.cbor')).read_bytes()))
        by_kind=defaultdict(Counter)
        max_extra=0
        for z,(kind,end,select,actual,original,binding,pages) in enumerate(jobs):
            values,sides,charge=provider.issue(end,select)
            root,paths,client=unpack_proof(keys,bits,select,values,sides)
            require(root==scope_fields(binding)[2] and paths==original and actual==values,
                    'joint normalized paths differ from original stock point bytes')
            by_kind[kind].update(charge)
            by_kind[kind]['transactions']+=1
            by_kind[kind]['client_native_joins']+=client
            by_kind[kind]['native_siblings']+=len(sides)
            max_extra=max(max_extra,charge['extra_joins'])
            if name=='full':
                packet, raw_words, cwords=service_packet((folder.parent/'input.note').read_bytes(),raw,rows,end,pages,sides,binding)
                request=[end,select,raw.at(end).root,root]
                expected.append(sha256(cbor.encode(tuple(tuple((p,rows[p]) for p in pp) for pp in pages))).digest())
                requests.append(request);packets.append(packet)
                rep[z]=sides
                by_kind[kind]['complete_independent_response_bytes']+=len(packet)
                by_kind[kind]['raw_return_occurrences']+=sum(map(len,pages))
                by_kind[kind]['distinct_output_bytes']+=sum(len(rows[p]) for p in {x for pp in pages for x in pp})
                by_kind[kind]['raw_inclusion_hash_words']+=raw_words
                by_kind[kind]['raw_consistency_hash_words']+=cwords
            else:
                require(sides==rep[z],'historical provider changed the native wire')
        if name=='bottom':
            require(max_extra==stats['theorem']['worst_extra_bottom']<=stats['theorem']['budget'],
                    'bottom-layer actual worst test diverged')
        if name == 'best-layers':
            require(max_extra==stats['theorem']['worst_extra_best_layers']<=stats['theorem']['budget'],
                    'optimized fixed layers failed their exact worst query')
        if name=='full':require(max_extra==0,'fully stored archive unnecessarily recomputed')
        stats['storage'][name].update(max_actual_joins=max_extra, query_counts=by_kind)
    (folder/'held.cbor').write_bytes(cbor.encode(requests))
    (folder/'packets.cbor').write_bytes(cbor.encode(packets))
    with TemporaryDirectory() as td:
        scratch=Path(td)
        for filename in ('held.cbor','packets.cbor','output.key'):
            copyfile(folder/filename,scratch/filename)
        copyfile(folder.parent/'input.key', scratch/'input.key')
        args=[sys.executable,str(Path(__file__).resolve()),'read',str(old.h),str(issuer),str(offline)]
        answer=json.loads(subprocess.check_output(args,cwd=scratch))
        require(answer['answers']==sha256(b''.join(expected)).hexdigest() and answer['transactions']==len(jobs),
                'detached verifier returned different originals')
        fields=unwire(packets[0]);wrong=list(packets)
        fields[3]=bytes([fields[3][0]^1])+fields[3][1:]
        wrong[0]=wire(fields);(scratch/'packets.cbor').write_bytes(cbor.encode(wrong))
        test=subprocess.run(args,cwd=scratch,capture_output=True)
        require(test.returncode!=0 and b'different original native root' in test.stderr,'accepted changed proper side value')
        fields=unwire(packets[0]);fields[5][0]+=b'!';wrong[0]=wire(fields)
        (scratch/'packets.cbor').write_bytes(cbor.encode(wrong))
        test=subprocess.run(args,cwd=scratch,capture_output=True)
        require(test.returncode!=0 and b'original' in test.stderr,'accepted changed original row')
    stats['cold_reader']=answer

    # Each timing child gets its selected archive and common primitive labels, with no full archive
    # or precomputed side proofs passed into the query routine.
    for name in ('full','bottom','best-layers','zero'):
        with TemporaryDirectory() as td:
            tmp=Path(td)
            for filename in ('primitive.cbor','requests.cbor'):
                copyfile(folder/filename,tmp/filename)
            copyfile(folder/(name+'.cbor'),tmp/'retained.cbor')
            args=[sys.executable,str(Path(__file__).resolve()),'time',str(old.h),str(core)]
            stats['storage'][name]['producer_cpu']=json.loads(subprocess.check_output(args,cwd=tmp))
    (folder/'verified.json').write_text(json.dumps(stats,indent=2)+'\n')
    print(folder,stats['theorem'],[(j,stats['storage'][j]['proper_words'].get('measured',0),
          stats['storage'][j]['max_actual_joins']) for j in ('full','bottom','zero')],flush=True)


def time_archive(height, core):
    from statistics import median
    from time import process_time_ns
    os.sched_setaffinity(0,{core})
    primitive=cbor.decode(Path('primitive.cbor').read_bytes())
    archive=Provider(height,primitive,cbor.decode(Path('retained.cbor').read_bytes()))
    queries=cbor.decode(Path('requests.cbor').read_bytes())
    samples=[];aggregate=''
    for _ in range(9):
        start=process_time_ns()
        answers=[archive.issue(date, keys)[:2] for date, _, keys in queries]
        samples.append((process_time_ns()-start)//len(queries))
        digest=sha256(cbor.encode(answers)).hexdigest()
        if aggregate:require(aggregate==digest,'unstable cold proof')
        aggregate=digest
    return dict(core=core, rounds=len(samples), median_us=median(samples)/1000,samples_ns=samples, output_sha256=aggregate)


if __name__=='__main__':
    if sys.argv[1:2]==['read']:
        print(json.dumps(detached(int(sys.argv[2]),Path('.'),Path('input.key').resolve(),Path('output.key').resolve(),
                                  Path(sys.argv[3]),Path(sys.argv[4]))))
    elif sys.argv[1:2]==['time']:
        print(json.dumps(time_archive(int(sys.argv[2]), int(sys.argv[3]))))
    else:
        parser=argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--audit-existing',action='store_true')
        parser.add_argument('--height',type=int,default=8)
        parser.add_argument('--batch',type=int,nargs='+',default=[1,2,4])
        parser.add_argument('--keys',type=int,default=8)
        parser.add_argument('--budget',type=int,default=8)
        parser.add_argument('--cpu',type=int,default=74)
        a=parser.parse_args()
        base=BASE/str(1<<a.height)
        base.mkdir(parents=True,exist_ok=True)
        if a.audit_existing:
            from public_repair_service import unwire
            for size in a.batch:
                folder=base/('batch'+str(size))
                report=folder/'verified.json'
                data=json.loads(report.read_text())
                captured=unwire((folder/'stock.wire').read_bytes())
                require(sha256((folder/'output.key').read_bytes()).hexdigest()==data['output_public_key_sha256'],
                        'registered synthetic operator changed')
                data['signed_output_history']=audit_output_prefixes(captured)
                report.write_text(json.dumps(data,indent=2)+'\n')
                print(folder,data['signed_output_history'])
            sys.exit()
        binaries=tools(base)
        inputs=generate(base,a.height,binaries[1])
        for batch in a.batch:
            folder,model,jobs,stats=calendar(base,a.height,batch,a.keys,a.budget,inputs,binaries)
            prepare_queries(folder,model,jobs,stats,inputs,binaries,a.cpu)
