"""Verify deadline-scheduled chirp, q-Pascal and Pascal prefixes and report actual historical tape costs."""

import argparse
from array import array
import ctypes as C
from hashlib import sha256
from itertools import combinations, product
import json
from math import gcd
from pathlib import Path
from random import Random
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from ct_cold_disclosure import TreeHash
from diagonal_moment_archive import MODES, Reader, Writer, build, library, offline, pointer
from prefix_moment_archive import G, P, transform


def binomials(n, mode):
    q=pow(G,-1,P) if mode=='qpascal' else 1
    rows=[]
    for t in range(n):
        old=rows[-1] if rows else []
        rows.append([1]+[(old[i]*pow(q,i,P)+old[i-1])%P for i in range(1,t)]+([1] if t else []))
    return rows


def solve(matrix,values):
    a=[[*row,v] for row,v in zip(matrix,values,strict=True)]
    for j in range(len(a)):
        pivot=next(i for i in range(j,len(a)) if a[i][j])
        a[j],a[pivot]=a[pivot],a[j]
        inv=pow(a[j][j],-1,P)
        a[j]=[v*inv%P for v in a[j]]
        for i,row in enumerate(a):
            if i!=j and row[j]:
                a[i]=[(v-row[j]*w)%P for v,w in zip(row,a[j],strict=True)]
    return [v[-1] for v in a]


def moment_matches():
    examples=0;minor_checks=0
    for mode in MODES:
        for n in range(7):
            triangle=binomials(n,mode)
            for data in product((0,1,P-1),repeat=n):
                from_native=offline(data,mode)
                assert from_native==offline(data,mode,naive=True)
                if mode=='chirp':
                    expected=[sum(x*pow(G,i*t,P) for i,x in enumerate(data[:t]))%P for t in range(1,n+1)]
                else:
                    expected=[sum(a*b for a,b in zip(v,data))%P for v in triangle]
                assert list(from_native)==expected
                examples+=1
        if mode!='chirp':
            rng=Random(517)
            for n in range(1,15):
                basis=binomials(n,mode)
                data=[rng.randrange(P) for _ in range(n)]
                z=offline(data,mode)
                for k in range(1,min(4,n)+1):
                    for holes in combinations(range(n),k):
                        matrix=[];rhs=[]
                        for d in range(k):
                            row=basis[n-1-d]+[0]*d
                            matrix.append([row[i] for i in holes])
                            rhs.append((z[n-1-d]-sum(v*x for i,(v,x) in enumerate(zip(row,data,strict=True))
                                                        if i not in holes))%P)
                        assert solve(matrix,rhs)==[data[i] for i in holes]
                        minor_checks+=1
    return examples,minor_checks


def alternative_rings(data):
    # Pocklington certificates: 2^64 is a fully factored divisor of p−1,
    # exceeds sqrt(p), and the witness has maximal 2-part order.
    moduli=[]
    for k,witness in ((12,5),(25,3),(27,5)):
        p=(k<<64)+1
        assert 1<<128>p and pow(witness,p-1,p)==1 and gcd(pow(witness,(p-1)//2,p)-1,p)==1
        moduli.append(p)
    assert moduli[0]*moduli[1]*moduli[2]>(1<<64)*(P-1)**2
    api=library()
    ptr=C.POINTER(C.c_uint64)
    api.diagonal_test_new.argtypes=[C.c_int,C.c_uint64]
    api.diagonal_test_new.restype=C.c_void_p
    api.diagonal_test_offline.argtypes=[ptr,C.c_uint64,ptr,C.c_int,C.c_uint64]
    api.diagonal_test_offline.restype=C.c_int
    checked=0
    for mode,name in enumerate(MODES):
        reference=offline(data,name,naive=True)
        for limit in (0,16,128):
            got=array('Q',[0])*len(data)
            assert api.diagonal_test_offline(pointer(data),len(data),pointer(got),mode,limit)==0 and got==reference
            handle=api.diagonal_test_new(mode,limit)
            assert handle
            try:
                for i,x in enumerate(data):
                    value=C.c_uint64()
                    assert api.diagonal_append(handle,i,x,C.byref(value))==0 and value.value==reference[i]
                    checked+=1
            finally:
                api.diagonal_free(handle)
    return checked


def check(root):
    examples,minors=moment_matches()
    rng=Random(12313)
    data=array('Q',[0,1,P-1,P-2,*[rng.randrange(P) for _ in range(1039)]])
    records=cuts=deadlines=0
    for mode in MODES:
        reference=offline(data,mode,naive=True)
        assert reference==offline(data,mode)
        p=root/mode
        with Writer(p,mode) as writer, Reader(p) as live:
            assert live.prefix(0,0)[0]==array('Q')
            for n,x in enumerate(data,1):
                assert writer.append(x)==reference[n-1] and live.size==n
                records+=1
                m=writer.metrics()
                h=n.bit_length()
                assert m['bands']==h and m['total_slots']==m['band_slots'] and m['last_slots']<=m['quota']
                assert m['reserved_words']==25*((1<<h)-1)
                assert m['completed_jobs']==sum(n//(1<<i)-1 for i in range(h))
                assert m['factor_lookahead_slots']==(0 if mode=='chirp' else 3*n)
                deadlines+=h
                cases=[(rng.randrange(n+1),rng.randrange(min(n,33)+1)),(n,min(4,n))]
                if n<=20:
                    cases.extend((n,r) for r in range(n+1))
                for t,k in cases:
                    k=min(t,k)
                    vals,stats=live.prefix(t,k)
                    if mode=='chirp':
                        want=transform(data[:t],0,t-k+1,k,direct=True) if k else array('Q')
                        want.reverse()
                        assert stats==dict(diagonal_words=k,raw_words=max(0,k-1))
                    else:
                        want=reference[t-k:t];want.reverse()
                        assert stats==dict(diagonal_words=k,raw_words=0)
                    assert vals==want
                    assert list(live.prefix(t,k,ascending=True)[0])==list(reversed(want))
                    cuts+=1
            with patch('diagonal_moment_archive.os.pwrite',side_effect=OSError('failed marker')):
                try:writer.append(12)
                except OSError:pass
                else:raise AssertionError('failed marker committed')
            assert live.size==len(data)
        assert (p/'raw').is_file()==(mode=='chirp')
        with Reader(p) as detached:
            assert detached.prefix(len(data),1)[0][0]==reference[-1]
    wide=alternative_rings(data[:257])
    return dict(independent_small_streams=examples,exhaustive_erasure_submatrices=minors,
                forced_wide_or_mixed_coefficients=wide,
                streamed_coefficients=records,checked_band_deadlines=deadlines,checked_historical_queries=cuts)


def stats(times):
    a=sorted(times)
    return dict(min=a[0],median=median(a),p99=a[(99*len(a)-1)//100],max=a[-1])


def bench(data,mode,root,rounds):
    n=len(data)
    small=min(n,2048)
    start=perf_counter_ns()
    naive=offline(data[:small],mode,naive=True)
    naive_ns=perf_counter_ns()-start
    start=perf_counter_ns()
    small_fast=offline(data[:small],mode)
    small_fast_ns=perf_counter_ns()-start
    assert naive==small_fast
    rng=Random(53277)
    questions=[(n,min(n,k)) for k in (1,2,16,127,511,2048)]
    for _ in range(190):
        t=rng.randrange(n+1)
        questions.append((t,rng.randrange(min(t,256)+1)))
    stats_list=[]
    for rep in range(rounds):
        start=perf_counter_ns()
        all_z=offline(data,mode)
        fast_ns=perf_counter_ns()-start
        assert all_z[:small]==naive
        target=root/f'{mode}-{rep}'
        start=perf_counter_ns()
        writer=Writer(target,mode)
        setup=perf_counter_ns()-start
        latencies=[]
        with writer:
            for t,x in enumerate(data,1):
                start=perf_counter_ns();z=writer.append(x);latencies.append(perf_counter_ns()-start)
                assert z==all_z[t-1]
            measured=writer.metrics()
        all_raw=all_cached=0
        with Reader(target) as reader:
            start=perf_counter_ns()
            actual=[]
            for t,k in questions:
                v,c=reader.prefix(t,k)
                actual.append(v);all_raw+=c['raw_words'];all_cached+=c['diagonal_words']
            read_ns=perf_counter_ns()-start
            for (t,k),v in zip(questions,actual,strict=True):
                if mode=='chirp':
                    w=transform(data[:t],0,t-k+1,k) if k else array('Q')
                    w.reverse()
                else:
                    w=all_z[t-k:t];w.reverse()
                assert v==w
        stats_list.append(dict(offline_all_ns=fast_ns,setup_ns=setup,stream_ns=sum(latencies),
                               append_ns=stats(latencies),query_ns=read_ns,queries=len(questions),
                               actual_raw_word_reads=all_raw,actual_coefficient_word_reads=all_cached,
                               raw_archive_bytes=(target/'raw').stat().st_size if (target/'raw').exists() else 0,
                               coefficient_archive_bytes=(target/'diagonal').stat().st_size,
                               format_bytes=(target/'format').stat().st_size,**measured))
    return dict(naive_rows=small,comparable_naive_ns=naive_ns,comparable_offline_ns=small_fast_ns,
                native_stream_sha256=sha256(all_z.tobytes()).hexdigest(),trials=stats_list)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',action='store_true')
    parser.add_argument('--corpus',type=Path)
    parser.add_argument('--verifier',type=Path)
    parser.add_argument('--ct-log')
    parser.add_argument('--rounds',type=int,default=3)
    args=parser.parse_args()
    if args.build:build()
    with TemporaryDirectory() as tmp:
        if args.corpus:
            from source_public_sample import load
            raw=args.corpus.read_bytes();s=load(raw,args.verifier,args.ct_log)
            assert s.base==0
            data=array('Q',(int.from_bytes(TreeHash.leaf(v)[:7],'little') for v in s.rows))
            report=dict(source_rows=len(data),signed_size=s.signed_size,original_root=s.tree.at(len(data)).root.hex(),
                        corpus_sha256=sha256(raw).hexdigest(),modes={m:bench(data,m,Path(tmp),args.rounds) for m in MODES})
        else:report=check(Path(tmp))
    print(json.dumps(report,sort_keys=True))
