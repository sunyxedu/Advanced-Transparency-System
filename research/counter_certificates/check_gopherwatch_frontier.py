"""Offline production-signed round trips from two preserved GopherWatch v0.1.0 checkpoints."""

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from functools import cache
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from shutil import which
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from check_matched_vindex_pages import save_report
from check_vindex_cold_windows import COLD, DEPLOY, digests, methods, unpack
from external_prefix_caps import decode, encode
from gopherwatch_frontier_store import Store, expand, make, projection, unpack_ids
from packed_digit_runs import require
from vindex_cold_public import CHECKSUM, REV, VERSION, call, compact, deployed_joint_answers, expand_proofs, links, make_joint
from vindex_cold_windows import decode_cold
from vindex_numeric_windows import Window


AREA = Path('tmp/gopherwatch-local-frontier-2026-11-24')
MODE = 'gw-frontier-v1'
SINGLE = 'gw-single-v1'
OPERATOR = 'vindex.gopherwatch.org+af4f4f3a+AYlEp21ErzmKZa+aqhjC8BQteyEtsVwmLzblkzHxn8et'


def receive(frame, args):
    mode,sig,evidence,bodies,words = unpack(frame)
    windows = [Window(*r) for r in args['requests']]
    keys = sorted({w.key for w in windows if w.lo < w.hi})
    if mode == MODE:
        evidence = expand(keys,evidence)
        mode = 'gopherwatch-two-dates'
    elif mode == SINGLE:
        head,body,pin,path = evidence
        rows = expand(keys,[0,[head,None],body,pin,path,[]])[2]
        mode,evidence = 'gopherwatch-v0.1.0',[head,rows,pin,path]
    require(mode in ('gopherwatch-v0.1.0','gopherwatch-two-dates'),'unrelated production proof')
    cfg = [None, SimpleNamespace(policy=bytes.fromhex(args['policy'])), None,
           args['wasm'], args['vm'], args['go']]
    answers,_ = decode_cold([mode,sig,evidence,bodies,words],'go',windows,args['dates'],cfg,
                            args['binary'],args['trust'],args['legacy'])
    return digests(answers)


def cold(frame, args):
    with TemporaryDirectory() as folder:
        result = run([sys.executable,Path(__file__).resolve(),'--read',args.resolve()],input=frame,
                     capture_output=True,cwd=folder)
    require(result.returncode == 0, 'isolated production reader rejected packet: '+result.stderr.decode()[-350:])
    return json.loads(result.stdout)


@cache
def compressed(data):
    return methods(data,True)


def frame(evidence, sig, bodies, hashes, mode=MODE):
    raw = compressed(encode([sig,bodies,hashes]))
    total = b'C'+compressed(encode([mode,sig,evidence,bodies,hashes]))
    split = b'S'+encode([compressed(encode([mode,evidence])),raw])
    return min((total,split),key=len),dict(whole=len(total),columns=len(split),index_cbor=len(encode(evidence)))


def negative(original, args):
    mode,sig,data,bodies,hashes = unpack(original)
    rejected = []
    for event in ('output_signature','masked_word','postings','false_absence_opening','earlier_consistency',
                  'raw_record','original_input_signature'):
        evidence, raw, payload = deepcopy(data),deepcopy(sig),deepcopy(bodies)
        if event == 'output_signature':
            used = next(h for h in evidence[1] if h is not None)
            used[0] = used[0][:-8]
        elif event == 'masked_word':
            mark = int.from_bytes(evidence[2][4],'little')
            require(mark != 0,'no actual paired operand in the selected mixed packet')
            ix = (mark & -mark).bit_length()-1
            bank = evidence[2][3]
            chunk = bytearray(bank[1])
            if bank[0] == 1:
                width = max(1,((len(chunk)//32-1).bit_length()+7)//8)
                ix = unpack_ids(bank[2],width)[ix]
            chunk[ix*32] ^= 1
            bank[1] = bytes(chunk)
        elif event == 'postings':
            tapes = evidence[2][0]
            i = next(i for i,t in enumerate(tapes) if t)
            tapes[i] = bytes([tapes[i][0]^1])+tapes[i][1:]
        elif event == 'false_absence_opening':
            tapes = evidence[2][0]
            tapes[next(i for i,t in enumerate(tapes) if not t)] = b'\0'
        elif event == 'earlier_consistency':
            evidence[5][1][0] = bytes(32)
        elif event == 'raw_record':
            payload[0] += b'x'
        else:
            raw[0] = raw[0][:-8]
        bad = b'CN'+encode([mode,raw,evidence,payload,hashes])
        try:
            cold(bad,args)
        except ValueError:
            rejected.append(event)
        else:
            raise ValueError('modified production material accepted: '+event)
    return rejected


def freezes():
    earlier = json.loads((DEPLOY/'cold-comparison.json').read_bytes())
    keys = earlier['keys']
    folder = COLD/'go'
    args_file = folder/'queries.json'
    config = json.loads(args_file.read_bytes())
    windows = [Window(*r) for r in config['requests']]
    require(keys == sorted({w.key for w in windows if w.lo < w.hi}),'different production requests')
    _,sig,initial,bodies,words = unpack((folder/'gopherwatch.packet').read_bytes())
    pin,end,binary = initial[2],config['dates'][-1],Path(config['legacy'])
    tapes, signed, originals = [],[],[]
    for cohort in ('cohort-a','cohort-b'):
        folder = DEPLOY/cohort
        # Accept only frozen local material. No fetch or fetch-on-miss fallback.
        proofs = {k:json.loads((folder/sha256(k.encode()).hexdigest()).read_bytes()) for k in keys}
        remembered = json.loads((folder/'verified').read_bytes())
        verified = call(binary,'offline',end,pin,proofs,remembered['Path'])
        require(verified == remembered, 'different signed production scope')
        tapes.append(compact(proofs,verified,pin))
        signed.append([verified['Output'],verified['Input']])
        originals.append(proofs)
    both = decode((DEPLOY/'links.cbor').read_bytes())
    require(links(binary,[t[0] for t in tapes],both) == both and signed == earlier['views'],
            'ordinary input or output consistency link changed')
    return earlier,keys,tapes,both,originals,args_file,binary,sig,bodies,words


def provenance(binary):
    homepage = (DEPLOY/'operator').read_bytes()
    version = (DEPLOY/'version').read_bytes()
    manifest = json.loads((DEPLOY/'module.json').read_bytes())
    require(OPERATOR.encode() in homepage and b'is in testing phase' in homepage and
            VERSION.encode() in version and manifest['Sum'] == CHECKSUM and manifest['Origin']['Hash'] == REV,
            'frozen operator identity or native client release differs')
    tool = which('go') or '/usr/local/go/bin/go'
    modules = run([tool,'version','-m',binary],check=True,capture_output=True).stdout
    require((b'github.com/transparency-dev/incubator\t'+VERSION.encode()+b'\t'+CHECKSUM.encode()) in modules
            and b'filippo.io/torchwood\tv0.9.0\t' in modules, 'different frozen verifier binary dependencies')
    return dict(operator_key=OPERATOR,operator_page_sha256=sha256(homepage).hexdigest(),
                documented_deployment='Public testing phase',reported_version=version.decode().strip(),
                module_sha=REV,module_sum=CHECKSUM,torchwood='v0.9.0')


def test():
    earlier,keys,tapes,both,jraw,args,binary,sig,bodies,words = freezes()
    AREA.mkdir(parents=True,exist_ok=True)
    previous = earlier['complete_fresh_choices']
    old_gold = earlier['matched']
    config = json.loads(args.read_bytes())
    cut = config['dates'][-1]
    windows = [Window(*r) for r in config['requests']]
    stores, scans, archive = {},{},{}
    for mode in ('direct','pair','one','frontier'):
        blob,stats = make(keys,tapes,both,mode)
        path = AREA/(mode+'.store')
        path.write_bytes(blob)
        decoded = Store(path.read_bytes())
        single = []
        for e,t in enumerate(tapes):
            for i,key in enumerate(keys):
                ev,work = projection(decoded,[e],[key])
                plain = expand([key],ev)
                require(plain[2] == [t[1][i]], 'single-client native proof or full postings changed')
                restored = expand_proofs(plain[1][e],plain[2],[key])
                require(restored[key] == jraw[e][key] or
                        (not jraw[e][key]['index_value'] and
                         dict(restored[key],index_value=jraw[e][key]['index_value']) == jraw[e][key]),
                        'changed upstream production response fields')
                official = call(binary,'offline',cut,plain[3],restored,[b64encode(x).decode() for x in plain[4]])
                require([official['Output'],official['Input']] == earlier['views'][e], 'different actual production signer')
                single.append(dict(date=e,key=key,joins=work['joins'],words=work['reads'],index_bytes=len(encode(ev))))
        if mode in ('direct','pair','one'):
            require(max(s['joins'] for s in single) <= int(mode == 'one'),'native single-query budget exceeded')
        stores[mode] = decoded
        scans[mode] = single
        archive[mode] = dict(stats, compressed=len(compressed(blob)),sha256=sha256(blob).hexdigest())
    frames, tables, tasks = {},{},{}
    for assignment in product((0,1), repeat=len(keys)):
        label = ''.join(map(str,assignment))
        old = make_joint(tapes,assignment,both)
        tables[label] = {}
        for mode,store in stores.items():
            evidence,work = projection(store,assignment)
            stock = expand(keys,evidence)
            require(stock == old, 'joint opening does not reconstruct all original bytes')
            if mode == 'pair':
                checked_roots,hits = deployed_joint_answers(stock,windows,cut,binary)
                require(checked_roots == {cut:tapes[0][2]} and list(map(len,hits)) == [x[0] for x in old_gold],
                        'issued native responses failed ordinary joint verification')
            encoded = encode(evidence)
            if mode in ('direct','pair'):
                tasks[label,mode] = evidence
            else:
                require(encoded == encode(tasks[label,'direct']), 'ordinary archive policies changed cold wire')
            tables[label][mode] = dict(index_cbor=len(encoded),server=work)
        tables[label]['original'] = previous[label]
    def cost(item):
        tag,evidence = item
        return tag,frame(evidence,sig,bodies,words)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for (label,mode),(packet,bill) in pool.map(cost,tasks.items()):
            tables[label][mode].update(bill,bytes=len(packet))
            frames[label,mode] = packet
    zero,one = '0'*len(keys),'1'*len(keys)
    published = {zero,one,earlier['cheapest_mixed']}
    for mode in ('direct','pair'):
        published.add(min(tables,key=lambda k:tables[k][mode]['bytes']))
    for label in sorted(published):
        for mode in ('direct','pair'):
            blob = frames[label,mode]
            require(cold(blob,args) == old_gold,'wrong complete genuine raw records and historical windows')
            (AREA/(label+'-'+mode+'.packet')).write_bytes(blob)
    singles = {}
    for e,name in enumerate((zero,one)):
        ev = tasks[name,'direct']
        scoped = [ev[1][e],ev[2],ev[3],ev[4]]
        measured = {}
        for title,code,source in [('original','gopherwatch-v0.1.0',tapes[e]),('joint',SINGLE,scoped)]:
            packet,bill = frame(source,sig,bodies,words,code)
            require(cold(packet,args) == old_gold,'single genuine covering issuance differs')
            measured[title] = dict(bytes=len(packet),**bill)
            (AREA/(name+'-single-'+title+'.packet')).write_bytes(packet)
        singles[name] = measured
    mixed = earlier['cheapest_mixed']
    rejected = negative(frames[mixed,'pair'],args)
    checks = [json.loads((DEPLOY/n/'verified').read_bytes()) for n in ('cohort-a','cohort-b')]
    report = dict(views=earlier['views'], map_roots=[s[0][1].split(b'\n')[0].decode() for s in tapes], keys=keys,
                  provenance=provenance(binary),
                  input_roots=[r['InputRoot'] for r in checks], output_roots=[r['OutputRoot'] for r in checks],
                  output_and_input_consistency_words=list(map(len,both)), archive=archive,single=scans,
                  all_assignments=tables,isolated_assignments=sorted(published),dedicated_one_head=singles,golden=old_gold,
                  raw_records=len(bodies),raw_body_bytes=sum(map(len,bodies)),raw_frontier_words=len(words),
                  shared_raw_compressed=len(compressed(encode([sig,bodies,words]))),
                  immutable_old_client_sha256=sha256(binary.read_bytes()).hexdigest(),rejections=rejected,
                  committed_output_roles='Original GopherWatch v0.1.0 operator and independent Go SumDB signatures. '
                    'Four captured names at two dates, with opaque frontier explicitly retained. '
                    'Source attestations, positions and replies verify against the registered operator. '
                    'No generic mapper execution, independent witness or uncaptured native topology is assumed.')
    save_report(AREA/'report.json',report)
    print(earlier['views'],{k:(v['words'],v['bytes'],v['compressed']) for k,v in archive.items()},
          [(k,tables[k]['original']['bytes'],tables[k]['direct']['bytes'],tables[k]['pair']['bytes']) for k in sorted(published)],
          flush=True)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--read':
        print(json.dumps(receive(sys.stdin.buffer.read(),json.loads(Path(sys.argv[2]).read_bytes()))))
    else:
        test()
