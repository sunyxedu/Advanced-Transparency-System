"""Read real certificate-format leaves at independently signed old heads through a replay-audited VIndex."""

import argparse
from base64 import b64decode, b64encode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from rfc_disk_paths import Files, Reader, Writer
from rfc_consistency_cache import SuffixCache
from vindex_history import Gateway, verify_at_checkpoint, verify_positions
from vindex_prefix_store import ChunkPages, PeakFile


def call(binary, mode, path, value, *, valid=True):
    result = subprocess.run([binary, mode, path], input=json.dumps(value), text=True, capture_output=True)
    if valid:
        if result.returncode:
            raise RuntimeError(result.stderr)
        return json.loads(result.stdout)
    assert result.returncode != 0, 'accepted an inconsistent signed packet'


def without_witness(encoded):
    signed = b64decode(encoded)
    lines = [line for line in signed.splitlines(keepends=True) if not line.startswith('— research.example/'.encode())
             or line.startswith(('— research.example/ct '.encode(), '— research.example/vindex '.encode()))]
    return b64encode(b''.join(lines)).decode()


def corpus(golden):
    dataset = json.loads(golden.read_bytes())
    assert len(dataset) == 10 and {item['entry_type'] for item in dataset} == {'x509','precert'}
    shared = 'com.flowers-to-the-world.'
    rows = []
    for entry in dataset:
        raw = bytes.fromhex(entry['leaf_hex'])
        assert len(raw) == entry['byte_length']
        pair = entry['index'] & ~1
        labels = (shared,shared+f'letsencrypt_sycamore2026h2.2025.08.22.{pair:02d}.')
        rows.append((raw, labels))
    # Repeat genuine records and include two label-free inputs in the same log.
    series = rows[:4]+[(b'',()),(b'not a parsed certificate',())]+rows[4:]+rows[3:7]+rows[:3]
    return tuple(raw for raw,_ in series), tuple(labels for _,labels in series)


def exercise(binary, wasm, golden, work):
    raws, labels = corpus(golden)
    missing = 'com.example.absent.'
    keys = sorted({k for row in labels for k in row} | {missing})
    public = dict(Records=[b64encode(r).decode() for r in raws], Cuts=[3,9,len(raws)], Keys=keys)
    bundle = call(binary,'produce',wasm,public)
    digest = sha256(wasm.read_bytes()).hexdigest()
    assert bundle['Trust']['MapperSHA'] == digest
    assert tuple(tuple(row or ()) for row in bundle['Mapped']) == labels
    trust = work/'trusted-keys.json'
    trust.write_text(json.dumps(bundle['Trust']))
    packet = bundle['Packet']
    # This process receives only verifier keys, signed checkpoints and standard /keys responses.
    checked = call(binary,'verify',trust,packet)
    assert len(checked['Pins']) == len(raws)+1 and set(checked['Lookups']) == set(keys)
    absent = checked['Lookups'][missing]
    assert absent['Value'] is None and absent['Size'] == len(raws)
    source = work/'original'
    source.mkdir()
    lookups = full = latest_reads = 0
    with Files(source,create=True) as f, (work/'posting-archive').open('xb+') as backing:
        arena = PeakFile(backing)
        lists = {}
        writer = Writer(f)
        cache = SuffixCache(1)
        assert writer.checkpoint(cache).hex() == checked['Pins'][0]
        for i, (raw, mapped) in enumerate(zip(raws, bundle['Mapped'])):
            writer.append(raw)
            assert writer.checkpoint(cache).hex() == checked['Pins'][i+1]
            for key in mapped or ():
                if key not in lists:
                    lists[key] = ChunkPages(arena,4)
                lists[key].append(i)
        for key, pages in lists.items():
            assert pages.postings.root().hex() == checked['Lookups'][key]['Value']
        with Files(source) as cold:
            reader = Reader(cold)
            for pin, hex_digest in enumerate(checked['Pins']):
                original = bytes.fromhex(hex_digest)
                assert reader.root(pin) == original
                for key in keys:
                    claim = checked['Lookups'][key]
                    assert claim['Source'] == checked['Pins'][-1] and claim['From'] == 0
                    size, root = claim['Size'], bytes.fromhex(claim['Source'])
                    value = bytes.fromhex(claim['Value']) if claim['Value'] is not None else None
                    gate = Gateway(lambda c: lists[key].page(c,size),0,size,value) if value is not None else None
                    for lower in {0,pin//2,pin}:
                        for latest in (True,False):
                            opening = gate.prove(lower,pin,latest) if gate else None
                            ordinals = verify_positions(value,0,size,lower,pin,latest,opening)
                            bodies,siblings = reader.disclose(ordinals,pin)
                            path = cache.cut(size,reader.perfect).consistency(pin)
                            assert path == reader.consistency(pin,size)
                            ans = verify_at_checkpoint(value,0,size,root,pin,original,lower,pin,latest,opening,
                                                       path,bodies,siblings)
                            want = tuple((p,raws[p]) for p in range(lower,pin) if key in labels[p])
                            assert ans == (want[-1:] if latest else want)
                            lookups += 1
                            full += int(not latest)
                            latest_reads += int(latest)
    # Both trust roles are required. A different valid key's signed response
    # also fails when the caller requests this exact key.
    source_missing = deepcopy(packet)
    source_missing['Pins'][2]=without_witness(packet['Pins'][2])
    call(binary,'verify',trust,source_missing,valid=False)
    audit_missing = deepcopy(packet)
    audit_missing['Lookups'][keys[0]]=without_witness(packet['Lookups'][keys[0]])
    call(binary,'verify',trust,audit_missing,valid=False)
    redirected = deepcopy(packet)
    redirected['Lookups'][keys[0]]=packet['Lookups'][keys[-1]]
    call(binary,'verify',trust,redirected,valid=False)
    wrong = deepcopy(bundle['Trust'])
    wrong['Output']['WitnessKey'] = wrong['Input']['WitnessKey']
    other = work/'other-policy.json'
    other.write_text(json.dumps(wrong))
    call(binary,'verify',other,packet,valid=False)
    return dict(raw_records=len(raws), golden_certificates=10, distinct_present=len(lists),
                signed_original_cuts=len(checked['Pins']), audited_publications=len(public['Cuts']), reads=lookups,
                complete_windows=full, latest_windows=latest_reads, rejected_packets_or_policies=4, wasm_sha256=digest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('fixture',type=Path)
    parser.add_argument('wasm',type=Path)
    parser.add_argument('golden',type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        report = exercise(args.fixture.resolve(strict=True),args.wasm,args.golden,Path(tmp))
        print(json.dumps(report,sort_keys=True))
