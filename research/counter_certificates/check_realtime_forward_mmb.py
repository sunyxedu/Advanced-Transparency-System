"""Compare every old F-MMB root to stock author geometry and verify actual historical raw memberships."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from urllib.request import urlopen

from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from realtime_forward_mmb import DEFAULT, Ordinary, Publisher, TightPublisher, merkle_join
from vindex_cold_windows import authenticate_raw


OUT = Path('tmp/entropy-ready-catalog-2026-11-25')
COMMIT = '2290ed7b88f131c9a1bfc4657ccf0db6d2c7ed83'
AUTHOR_FILE = '716a03ed150a17a1aca372e68b2f36b81a6f8260dd06ce01b11c915ffa436c26'
JARS = [('clojure','1.11.1','2381b6e9423ab465151455944903d13a56243d6006b9194afc1bf4f8710cb4de'),
        ('spec.alpha','0.3.218','67ec898eb55c66a957a55279dd85d1376bb994bd87668b2b0de1eb3b97e8aae0'),
        ('core.specs.alpha','0.2.62','06eea8c070bbe45c158567e443439681bc8c46e9123414f81bfa32ba42d6cbc8')]


def stock_installation():
    checkout = OUT/'upstream-mmb'
    if not checkout.exists():
        subprocess.run(['git','clone','--quiet','https://github.com/w3f/merkle-mountain-belt-clj.git',
                        str(checkout)],check=True)
        subprocess.run(['git','-C',str(checkout),'checkout','--quiet','--detach',COMMIT],check=True)
    require(subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD']).decode().strip()==COMMIT
            and sha256((checkout/'src/primitives/core.clj').read_bytes()).hexdigest()==AUTHOR_FILE,
            'unexpected author source')
    library = OUT/'clojure'
    library.mkdir(exist_ok=True)
    for name, version, checksum in JARS:
        file = name+'-'+version+'.jar'
        path = library/file
        if not path.exists():
            with urlopen('https://repo.maven.apache.org/maven2/org/clojure/'+name+'/'+version+'/'+file,
                         timeout=30) as response:
                data = response.read()
            require(sha256(data).hexdigest()==checksum,'unapproved dependency')
            path.write_bytes(data)
        require(sha256(path.read_bytes()).hexdigest()==checksum,'changed JVM dependency')
    return checkout, library


def clojure_oracle(leaves, case):
    checkout, library = stock_installation()
    source, output = OUT/(case+'-f-mmb.leaves'), OUT/(case+'-f-mmb.roots')
    source.write_bytes(b''.join(leaves))
    subprocess.run(['java','-Xmx650m','-cp',str(library/'*')+':'+str(checkout/'src'),
                    'clojure.main',str(Path(__file__).with_name('realtime_forward_mmb_oracle.clj')),
                    str(source),str(output)],check=True)
    data = output.read_bytes()
    require(len(data)==32*len(leaves),'incomplete JVM catalogue')
    return data


def heights(n):
    return [i+((n+1)>>i & 1) for i in reversed(range((n+1).bit_length()-1))]


def memberships(rows, leaves, roots, dates):
    from functools import cache
    @cache
    def sub(start, h):
        if not h:
            return leaves[start]
        return merkle_join(sub(start,h-1),sub(start+(1<<(h-1)),h-1))

    samples = []
    for n in sorted({dates[i*(len(dates)-1)//6] for i in range(7)}):
        for index in sorted({0,n//2,n-1,(29*n+13) % n}):
            hs = heights(n)
            start = 0
            prefix = DEFAULT
            for j, h in enumerate(hs):
                end = start+(1<<h)
                if index < end:
                    break
                prefix = merkle_join(prefix,sub(start,h))
                start = end
            siblings = [sub(((index>>i)^1)<<i,i) for i in range(h)]
            after = []
            for other in hs[j+1:]:
                after.append(sub(end,other))
                end += 1<<other
            def check(value):
                for i, neighbour in enumerate(siblings):
                    value = merkle_join(neighbour,value) if (index>>i)&1 else merkle_join(value,neighbour)
                value = merkle_join(prefix,value)
                for newer in after:
                    value = merkle_join(value,newer)
                return value == roots[32*(n-1):32*n]
            require(check(TreeHash.leaf(rows[index])) and not check(TreeHash.leaf(rows[index]+b'\0')),
                    'historical native membership failed or accepted a changed original leaf')
            samples.append((n,index,len(siblings)+int(j!=0)+len(after)))
    return samples


def run(case):
    _, dates, rows, tree, _, size, _ = load(case)
    kind = 'go' if case.startswith('go') else case
    note = config('go' if kind == 'go' else 'sabre')[-1]
    sig, *_ = authority(case,dates)
    signed = authenticate_raw(kind,len(rows),tree.at(len(rows)).root,sig,note)
    require(signed==size,'different original operator signature')
    leaves = [TreeHash.leaf(row) for row in rows]
    dates_set = set(dates)
    chronological = []
    for n, value in enumerate(leaves,1):
        cur, width = value, 1
        while chronological and chronological[-1][0] == width:
            cur = TreeHash.join(chronological.pop()[1],cur)
            width *= 2
        chronological.append((width,cur))
        if n in dates_set:
            raw_root = cur
            for _,older in reversed(chronological[:-1]):
                raw_root = TreeHash.join(older,raw_root)
            require(raw_root==tree.at(n).root,'a raw date differs from the original RFC prefix')
    oracle = clojure_oracle(leaves, case)
    ordinary, quick, tight = Ordinary(), Publisher(), TightPublisher()
    levels = [[] for _ in range(len(rows).bit_length()+1)]
    def source_word(start, width):
        return levels[width.bit_length()-1][start//width]
    rfc = Ordinary(join=TreeHash.join)
    reused = TightPublisher(join=TreeHash.join, mountain_at=source_word)
    max_extra = max_source = max_reads = source_joins = 0
    rfc_commitments = sha256()
    scores = [Counter() for _ in range(3)]
    largest = [(0,0)]*3
    for n, value in enumerate(leaves,1):
        expected = oracle[(n-1)*32:n*32]
        for i, algorithm in enumerate((ordinary,quick,tight)):
            start = algorithm.work
            require(algorithm.append(value)==expected,'online algorithm differs from the author geometry')
            amount = algorithm.work-start
            scores[i][amount] += 1
            largest[i] = max(largest[i],(amount,n))
        block, h = value, 0
        levels[h].append(block)
        while len(levels[h])%2 == 0:
            block = TreeHash.join(levels[h][-2],block)
            h += 1
            levels[h].append(block)
        max_source = max(max_source,h)
        source_joins += h
        prev, reads = reused.work, reused.source_reads
        result = reused.append(value)
        require(result == rfc.append(value), 'original RFC-mountain composition changed its F-MMB root')
        rfc_commitments.update(result)
        max_extra = max(max_extra,reused.work-prev)
        max_reads = max(max_reads,reused.source_reads-reads)
    old = memberships(rows,leaves,oracle,dates)
    last = len(rows)+1
    height = last.bit_length()-1
    obligatory = 3*(last-1)+1-last.bit_count()-height-height*(height+1)//2
    require(ordinary.work == obligatory and largest[2][0] <= 3 and max_extra <= 2,
            'observed work disagrees with the exact native gates or worst-case bound')

    return dict(case=case,raw=len(rows),original_signed_size=signed,original_rfc_dates=dates,
                upstream_commit=COMMIT,upstream_geometry_sha256=AUTHOR_FILE,
                native_hash='SHA-256(left||right) with 32-byte zero unary default; item is 0x00||genuine raw row',
                authority='Original raw prefix authenticated by operator; derived roots independently recomputed',
                online_all_root_sha256=sha256(oracle).hexdigest(),historical_native_proofs=old,
                worst_count_and_last_position=largest,ordinary_histogram=scores[0],prepared_histogram=scores[1],tight_histogram=scores[2],
                ordinary_total=ordinary.work,prepared_total=quick.work,tight_total=tight.work,
                tight_nonempty_live_digests=tight.raw.occupied+tight.prefix.occupied,
                rfc_hash_reuse=dict(new_hash_max=max_extra,new_hash_total=reused.work,
                    source_peak_reads=reused.source_reads,source_reads_max=max_reads,
                    preexisting_rfc_joins=source_joins,max_preexisting_rfc_joins=max_source,
                    all_root_sha256=rfc_commitments.hexdigest()),
                prepared_nonempty_live_digests=quick.raw.occupied+quick.prefix.occupied)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+',choices=('go','go49152','sabre','argon'))
    args = parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    for case in args.cases:
        report = run(case)
        (OUT/(case+'-f-mmb.json')).write_text(json.dumps(report,indent=2)+'\n')
        print(case,report['raw'],report['worst_count_and_last_position'],
              report['ordinary_total'],report['tight_total'],report['rfc_hash_reuse'],flush=True)
