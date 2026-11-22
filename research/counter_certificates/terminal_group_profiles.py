"""Recover the exact cardinality tradeoff from the same native outer hash graphs used by the timing fixture."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
from struct import iter_unpack, unpack

from check_alphabetic_groups import ordered, profile
from packed_digit_runs import require
from rank_page_cover import split_size


def joined(left,right):
    # Entry j-1 is the number of internal nodes of full height j, including the preserved original group interiors.
    extent=max(len(left),len(right))
    result=[a+b for a,b in zip((*left,*([0]*(extent-len(left)))),(*right,*([0]*(extent-len(right)))),strict=True)]
    return tuple((*result,1))


@lru_cache(maxsize=4096)
def rfc_shape(n):
    if n==1:return ()
    k=split_size(n)
    return joined(rfc_shape(k),rfc_shape(n-k))


def work(hist,k):
    return sum(min(k,v) for v in hist)


def brute():
    cases=0
    def shape(node):
        return () if node==1 else joined(shape(node[0]),shape(node[1]))
    for n in range(1,9):
        for tree in ordered((1,)*n):
            x=shape(tree);proof=profile(tree)
            require(all(work(x,k)==proof[k] for k in range(1,n+1)),'different dynamic-program cardinality profile')
            cases+=1
    return cases


def outputs(blob,inputs):
    require(blob[:8]==b'GBplan01','not the checked terminal plan')
    n,j,p=unpack('>III',blob[8:20]);require(n==len(inputs) and len(blob)==20+8*(j+p),'invalid native plan')
    values=list(inputs)
    records=iter_unpack('>II',blob[20:])
    for _ in range(j):
        a,b=next(records);values.append(joined(values[a],values[b]))
    return [(k,values[i]) for k,i in records]


def evaluate(folder):
    blob=(folder/'groups.bin').read_bytes();require(blob[:8]==b'GBdata01','different group fixture')
    n,keys=unpack('>II',blob[8:16]);require(len(blob)==16+n*64,'different source group count')
    original=[rfc_shape(int.from_bytes(blob[16+64*i+24:16+64*i+32],'big')) for i in range(n)]
    result={}
    for role in ('all','final'):
        reference=outputs((folder/f'slot-{role}.bin').read_bytes(),original)
        by_method={}
        for name in ('mmb','rfc'):
            candidate=outputs((folder/f'{name}-{role}.bin').read_bytes(),original)
            worst=Counter();single=Counter();different=0;witness=None
            for position,((k,a),(group,b)) in enumerate(zip(candidate,reference,strict=True)):
                require(k==group and sum(a)==sum(b),'unmatched native posting histories')
                # Both profiles are affine between adjacent sorted breakpoints, so checking just these k is exact.
                excess={p:work(a,p)-work(b,p) for p in {1,*a,*b}}
                require(min(excess.values())>=0,'exact slot tree loses at an original occurrence batch size')
                gap=max(excess.values());w=min(p for p,v in excess.items() if v==gap)
                worst[gap]+=1;single[len(a)-len(b)]+=1;different+=a!=b
                if witness is None or gap>witness['difference']:
                    witness=dict(output=position,key_index=k,occurrences=sum(b)+1,k=w,difference=gap,
                                 compared_hashes=work(a,w),slot_hashes=work(b,w))
            by_method[name]=dict(output_count=len(reference),different_profiles=different,
                                 largest_batch_excess=dict(sorted(worst.items())),singleton_excess=dict(sorted(single.items())),witness=witness)
        result[role]=by_method
    (folder/'profiles.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('work',type=Path);args=cli.parse_args()
    print('checked ordered tree profiles',brute())
    for case in ('sabre128','go49152','uneven'):
        result=evaluate(args.work/case)
        print(case,{k:v['largest_batch_excess'] for k,v in result['final'].items()})
