"""Run or independently verify both authentic Keccak MMB managers and their historical proof bytes."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
from urllib.request import urlopen

from check_causal_native_archive import authority
from check_realtime_forward_mmb import COMMIT, OUT, stock_installation
from check_shared_window_genesis import config
from check_signed_native_hard import raw_sides
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from double_mmb_proofs import Bank, geometry, keccak256, membership, refresh, verify_increment, verify_refresh
from external_prefix_caps import encode
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
from vindex_cold_windows import authenticate_raw
from vindex_history import verify_raw_records


HERE = OUT/'double'
CLOJARS = 'https://repo.clojars.org'
MAVEN = 'https://repo.maven.apache.org/maven2'
EXTRAS = [
    (CLOJARS,'rhizome','rhizome','0.2.9','82482d9417a33ff101a55cb196dec5329d5880ef3dc6606f543bfe2b5f052149'),
    (CLOJARS,'macroz','tangle','0.2.2','6ebc94c038fad1606518f919a249fc3acad63fad6cc468d0150d2daecd13a66b'),
    (CLOJARS,'com.clojure-goes-fast','clj-async-profiler','0.5.1','9ca48248b69321df406ea18821edc8c9ac78c5e2a6eef93bca64259b44372ddd'),
    (CLOJARS,'org.flatland','ordered','1.5.7','017c8d5e8343cb6c1cac2ebef90f06b5b39080a552bc81ac428b6d2fdaff10d8'),
    (CLOJARS,'hiccup','hiccup','1.0.5','0fd4a7e47461dbdae720b684b197164ebb693bb6358c8e1467ffa787076c07fc'),
    (MAVEN,'org.clojure','test.check','1.1.0','9dc265332baf86206dea86083f618d53ba0fb2a56d66369d522a0d7643188811'),
    (MAVEN,'org.bouncycastle','bcprov-jdk18on','1.78.1','add5915e6acfc6ab5836e1fd8a5e21c6488536a8c1f21f386eeb3bf280b702d7')]


def installation():
    checkout, library = stock_installation()
    require(subprocess.run(['git','-C',str(checkout),'diff','--quiet',COMMIT,'--','src']).returncode==0,
            'patched upstream cryptographic source')
    for name, fingerprint in [('hashing.clj','e1881157a3c957c5870c74b0e6823e81d4e957c6e499df9f9a45ce8e52ab725f'),
                              ('linked_peaks.clj','f09a31b31f362471ae2562401999c5bccdeaf4570bc38ecc268ac8ba9ee5a8fb')]:
        require(sha256((checkout/'src'/name).read_bytes()).hexdigest()==fingerprint,'unapproved stock manager')
    for base, group, name, ver, checksum in EXTRAS:
        filename = name+'-'+ver+'.jar'
        dest = library/filename
        if not dest.exists():
            url = '/'.join((base,group.replace('.','/'),name,ver,filename))
            with urlopen(url,timeout=30) as response:
                data = response.read()
            require(sha256(data).hexdigest()==checksum,'incorrect JVM dependency')
            dest.write_bytes(data)
        require(sha256(dest.read_bytes()).hexdigest()==checksum,'changed JVM dependency')
    return checkout.resolve(),library.resolve()


def invoke(case, leaves, out, queries, mode, *, pinned=None, official_count=None, indexed=False, script=None):
    checkout,library=installation()
    source = Path(__file__).with_name('double_mmb_stock.clj') if script is None else script
    cmd = ['java','-Xms250m','-Xmx2300m','-Djava.awt.headless=true','-cp',str(library/'*')+':src',
           'clojure.main',str(source.resolve()),
           'scale' if official_count is not None else str(leaves.resolve()),
           str(official_count if official_count is not None else leaves.stat().st_size//32),
           str(out.resolve()),mode,str(queries.resolve())]
    if indexed:
        cmd.append('indexed')
    if pinned is not None:
        cmd=['taskset','-c',str(pinned),*cmd]
    with (Path(str(out)+'.log')).open('w') as log:
        subprocess.run(cmd,cwd=checkout,stdout=log,stderr=subprocess.STDOUT,check=True)


def stats(base):
    rows=list(struct.iter_unpack('>BBBQ',Path(str(base)+'.work').read_bytes()))
    total=[spent+extra for spent,extra,_,_ in rows]
    return rows,dict(n=len(rows),work=sum(total),histogram=Counter(total),lookaheads=sum(r[1] for r in rows),
                     actual_echo_hits=sum(r[2] for r in rows))


def prefix_debt(prior, after):
    outstanding=0
    histogram=Counter()
    for old,new in zip(prior,after,strict=True):
        outstanding+=sum(new[:2])-sum(old[:2])
        histogram[outstanding]+=1
    return histogram


def rejected(call):
    try:
        call()
    except ValueError:
        return True
    return False


def check(case, *, reused=False, all_intermediate=True):
    HERE.mkdir(parents=True,exist_ok=True)
    _,dates,rows,raw,_,expected_size,_=load(case)
    origin='go' if case.startswith('go') else case
    signature,*_=authority(case,dates)
    signed=authenticate_raw(origin,len(rows),raw.at(len(rows)).root,signature,
                            config('go' if origin=='go' else 'sabre')[-1])
    require(signed==expected_size,'signed original size differs')
    leaves=[TreeHash.leaf(body) for body in rows]
    leaf_file=OUT/(case+'-f-mmb.leaves')
    if leaf_file.exists():
        require(leaf_file.read_bytes()==b''.join(leaves),'native input file disagrees with original signed bytes')
    else:
        leaf_file.write_bytes(b''.join(leaves))
    selected=sorted({2,3,9,19,64,len(rows),*[dates[i*(len(dates)-1)//6] for i in range(7)]})
    qs=HERE/(case+'.queries')
    qs.write_text(''.join(f'{n} {i}\n' for n in selected for i in sorted({0,n//2,n-1})))
    old,new=(HERE/(case+'-'+suffix) for suffix in ('stock','early'))
    if not reused:
        invoke(case,leaf_file,old,qs,'old')
        invoke(case,leaf_file,new,qs,'early')
    def read(base,suffix):
        return Path(str(base)+suffix).read_bytes()
    stock=read(old,'.roots')
    require(len(stock)==32*len(rows) and stock==read(new,'.roots'),'different stock Keccak head')
    paths=read(old,'.paths')
    require(paths==read(new,'.paths'),'different original stock proof bytes')
    prior,base=stats(old)
    after,early=stats(new)
    require(base['n']==early['n']==len(rows) and max(base['histogram'])==5 and max(early['histogram'])<=4,
            'original hash ledgers differ from their proved upper bounds')
    bank=Bank(leaves)
    def pin(t):
        return stock[32*(t-1):32*t]
    # Use the arrived leaf digests and the independent public topology only; the original manager
    # obtains its hashes through its own linked nodes, preexisting optimization and Keccak backend.
    check_dates=range(1,len(rows)+1) if all_intermediate else sorted(set(selected+dates))
    lower_checks = {}
    for t in check_dates:
        require(bank.word(geometry(t))==pin(t),'independent bare Merkle value differs from stock')
        if all_intermediate and t in (1169, 2048):
            expected = 3508 if t==1169 else 6229
            hashed = len(set(bank.words.values()))
            distinct = len(set(bank.atoms[:t]))
            require(distinct!=t or hashed==expected,'genuine hash history and free-term certificate differ')
            lower_checks[t] = dict(distinct_input_words=distinct,distinct_native_nonleaves=hashed,
                                   formal_gate_bound_for_fresh_inputs=expected)
    path_tests=Counter()
    for line in paths.decode().splitlines():
        size, index, val, path=line.split(' ')
        t,i=int(size),int(index)
        wire=bytes.fromhex(path.replace(',',''))
        require(bytes.fromhex(val)==bank.atoms[i] and wire==bank.membership(t,i),
                'stock membership adapter and independent Merkle siblings differ')
        membership(pin(t),t,i,bank.atoms[i],wire)
        bad=keccak256(b'\0'+TreeHash.leaf(rows[i]+b'\0'))
        require(rejected(lambda: membership(pin(t),t,i,bad,wire)),'altered original value accepted')
        path_tests.update(packets=1,native_operand_bytes=len(wire))
    decisions=[]
    for m,n in sorted({(max(1,t-k),t) for t in selected if t>=3 for k in (1,2,31,t//3)}):
        ip=bank.increment(m,n)
        verify_increment(pin(m),pin(n),m,n,ip)
        require(rejected(lambda: verify_increment(pin(m),pin(n),m,n,ip[:-1])),'truncated increment accepted')
        require(rejected(lambda: verify_increment(pin(n),pin(m),m,n,ip)),'swapped real heads accepted')
        i=(17*m+13)%m
        old_mp=bank.membership(m,i)
        delta=refresh(bank,pin(m),m,n,i,old_mp)
        rebuilt=verify_refresh(pin(m),pin(n),m,n,i,bank.atoms[i],old_mp,delta)
        new_mp=bank.membership(n,i)
        require(rebuilt==new_mp,'updated membership differs from the genuine new path')
        require(rejected(lambda: verify_refresh(pin(m),pin(n),m,n,i,bank.atoms[i],old_mp,delta+b'x')),
                'trailing refresh evidence accepted')
        # The newly committed root is one 32-byte word; the prefix proof is separately paid.
        newest=n-1
        recent=bank.membership(n,newest)
        membership(pin(n),n,newest,bank.atoms[newest],recent)
        raw_proof=raw_sides(raw.at(n),[newest],rows)
        verify_raw_records(n,raw.at(n).root,[newest],(rows[newest],),
                           tuple(raw_proof[i:i+32] for i in range(0,len(raw_proof),32)))
        decisions.append(dict(old=m,new=n,updated_index=i,retrieve_index=newest,
               commitment_bytes=32,increment_bytes=len(ip),new_recent_membership_bytes=len(recent),
               cached_old_path_bytes=len(old_mp),refresh_bytes=len(delta),retransmit_same_leaf_path_bytes=len(new_mp),
               new_original_body_bytes=len(rows[newest]),new_original_rfc_membership_bytes=len(raw_proof),
               bridge_to_captured_rfc_endpoint_bytes=32*len(consistency_path(raw.at(len(rows)),n))))
    return dict(case=case,rows=len(rows),signed_size=signed,operator_attachment_bytes=len(encode(signature)),
                old_rfc_cuts=dates,manager_commit=COMMIT,original_leaf_bytes=sum(map(len,rows)),
                bare_index_seed='Keccak256(0x00 || RFC leaf digest); same arrived source bytes',
                distinct_original_leaf_digests=len(set(leaves)),
                original_root_authority='original RFC operator pin verified; MMB heads derived locally by both native managers',
                original_stock=base,early=early,observed_cumulative_extra_hashes=prefix_debt(prior,after),
                all_published_roots_sha256=sha256(stock).hexdigest(),
                independent_root_checks=len(check_dates),finite_lower_control=lower_checks,
                stock_membership=path_tests,services=decisions,
                issued_root_digest_bytes=len(stock),stock_paths_content_sha256=sha256(paths).hexdigest())


def official_vector(*, reused):
    count = 100000
    expected = '63f928832b17f4e4498af4f5bf6b9fdd84c54d5c46e92f41477b5bfc5d11ab1f'
    checkout,_ = installation()
    require(expected in (checkout/'src/cached-keccak-roots.edn').read_text(),'official published vector changed')
    dates = (1169,2048,10000,count)
    query = HERE/'scale.queries'
    query.write_text(''.join(f'{n} {i}\n' for n in dates for i in (0,n//2,n-1)))
    old,new = (HERE/('scale-'+s) for s in ('old','early'))
    if not reused:
        for base,mode in ((old,'old'),(new,'early')):
            invoke('scale',None,base,query,mode,official_count=count)
    def read(base,suffix):
        return Path(str(base)+suffix).read_bytes()
    roots=read(old,'.roots')
    require(len(roots)==32*count and roots==read(new,'.roots') and roots[-32:].hex()==expected,
            'original operator-independent official vector mismatch')
    packets=read(old,'.paths')
    require(packets==read(new,'.paths'),'public SCALE membership paths differ')
    bank=Bank((keccak256(i.to_bytes(8,'little')) for i in range(1,count+1)),prepared_atoms=True)
    for line in packets.decode().splitlines():
        size,pos,atom,words=line.split(' ')
        n,i=int(size),int(pos)
        proof=bytes.fromhex(words.replace(',',''))
        require(bytes.fromhex(atom)==bank.atoms[i] and bank.membership(n,i)==proof,'wrong public SCALE proof')
        membership(roots[32*(n-1):32*n],n,i,bank.atoms[i],proof)
    return dict(rows=count,manager_commit=COMMIT,published_keccak=expected,
                every_root_sha256=sha256(roots).hexdigest(),stock=stats(old)[1],early=stats(new)[1],
                verified_stock_memberships=len(packets.splitlines()))


def duplicate_inputs(*, reused):
    count=2048
    true_words=(OUT/'sabre-f-mmb.leaves').read_bytes()[:64]
    require(len(true_words)==64 and true_words[:32]!=true_words[32:],'need two existing Sabre row digests')
    tape=[true_words[32:] if i%3==2 else true_words[:32] for i in range(count)]
    file=HERE/'duplicates.leaves'
    file.write_bytes(b''.join(tape))
    dates=(2,3,17,1169,count)
    query=HERE/'duplicates.queries'
    query.write_text(''.join(f'{n} {i}\n' for n in dates for i in sorted({0,1,n//2,n-1})))
    stems=[HERE/('duplicates-'+s) for s in ('old','early')]
    if not reused:
        for base,mode in zip(stems,('old','early'),strict=True):
            invoke('duplicates',file,base,query,mode,indexed=True)
    def read(i,ext):
        return Path(str(stems[i])+ext).read_bytes()
    roots=read(0,'.roots')
    require(roots==read(1,'.roots') and read(0,'.paths')==read(1,'.paths'),'position-bound duplicate histories differ')
    atoms=[keccak256(b'\0'+i.to_bytes(8,'little')+word) for i,word in enumerate(tape,1)]
    bank=Bank(atoms,prepared_atoms=True)
    for i in range(1,count+1):
        require(bank.word(geometry(i))==roots[32*(i-1):32*i],'incorrect MMB on a repeated raw body')
    paths=read(0,'.paths').decode().splitlines()
    for line in paths:
        ns,ps,raw,words=line.split(' ')
        n,i=int(ns),int(ps)
        pin=roots[32*(n-1):32*n]
        packet=bytes.fromhex(words.replace(',',''))
        require(bytes.fromhex(raw)==atoms[i] and bank.membership(n,i)==packet,'wrong position-bound original path')
        membership(pin,n,i,atoms[i],packet)
        altered=keccak256(b'\0'+(i+2).to_bytes(8,'little')+tape[i])
        require(rejected(lambda: membership(pin,n,i,altered,packet)),'same body passed with wrong original ordinal')
    return dict(rows=count,distinct_original_bodies=2,distinct_position_bound_atoms=len(set(atoms)),
                input_scope='synthetic repetition of two genuine Sabre source rows; experimental schedule',
                manager_commit=COMMIT,encoding='Keccak256(0x00 || one-based u64le original position || RFC leaf)',
                all_roots_sha256=sha256(roots).hexdigest(),verified_native_paths=len(paths),
                stock=stats(stems[0])[1],early=stats(stems[1])[1])


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+',choices=('go','go49152','sabre','argon','scale','duplicates'))
    parser.add_argument('--reuse-stock',action='store_true')
    parser.add_argument('--check-issuances',action='store_true',help='third independent geometry check only at original releases and samples')
    opts=parser.parse_args()
    for c in opts.cases:
        HERE.mkdir(parents=True,exist_ok=True)
        if c in ('scale','duplicates'):
            report=(official_vector if c=='scale' else duplicate_inputs)(reused=opts.reuse_stock)
            (HERE/(c+'.json')).write_text(json.dumps(report,indent=2)+'\n')
            print(c,report,flush=True)
            continue
        report=check(c,reused=opts.reuse_stock,all_intermediate=not opts.check_issuances)
        (HERE/(c+'.json')).write_text(json.dumps(report,indent=2)+'\n')
        print(c,report['original_stock'],report['early'],len(report['services']),flush=True)
