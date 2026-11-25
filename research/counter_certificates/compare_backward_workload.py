"""Pinned old-head, mixed-key schedules and source packets for the four original public corpora."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
from time import process_time

import zstandard

from check_version_page_service import load
from compare_backward_origin import auth_packet,configuration
from external_prefix_caps import decode,encode
from packed_digit_runs import require


AREA=Path('tmp/backward-radix-comparison-2026-11-25').resolve()
NAMES={'sabre':'sabre8192','argon':'argon24576','go49152':'go49152','go':'go262144'}
Z3=zstandard.ZstdCompressor(level=3);Z12=zstandard.ZstdCompressor(level=12);Z19=zstandard.ZstdCompressor(level=19)


def compress(obj,*,major=False):
    body=encode(obj)
    menu=[(b'C0'+body,'cbor'),(b'CZ'+Z3.compress(body),'zstd3'),(b'CZ'+Z12.compress(body),'zstd12')]
    if not major:
        menu.append((b'CZ'+Z19.compress(body),'zstd19'))
    return min(menu,key=lambda m:len(m[0]))


def decompress(buf):
    require(buf[:2] in (b'C0',b'CZ'),'unrecognized test transport')
    body=buf[2:] if buf[:2]==b'C0' else zstandard.ZstdDecompressor().decompress(buf[2:],max_output_size=1<<29)
    return decode(body)


def schedule(dates,posts,raw):
    rng=Random(169906)
    cuts=sorted({0,(len(dates)-1)//3,2*(len(dates)-1)//3,len(dates)-1})
    out=[]
    for x in cuts:
        n=dates[x];live=sorted((bisect_left(v,n),k) for k,v in posts.items() if v[0]<n)
        hot=live[-1][1];rare=live[0][1];other=[k for _,k in rng.sample(live,min(6,len(live)))]
        missing=b'!!outside-comparison!!';gap=rare+b'~'
        while gap in posts:gap+=b'~'
        cohorts={'empty':[(hot,n//2,n//2,False)],'absence':[(gap,0,n,False)],'latest-hot':[(hot,0,n,True)],
                 'full-hot':[(hot,0,n,False)],'historical-band':[(rare,n//4,max(n//4,3*n//4),False)],
                 'mixed':[(hot,0,n,True),(gap,0,n,False),(rare,0,n,False),
                          *((k,max(0,n-96),n,False) for k in other if k not in (hot,rare))],
                 'multikey-window':[(k,max(0,n-32),n,False) for k in [hot,*other,missing]]}
        for label,qs in cohorts.items():
            distinct={}
            for k,lo,hi,last in qs: distinct.setdefault(k,[k,lo,hi,last])
            out.append([label,x+1,n,raw.at(n).root,list(distinct.values())])
    return out


def prepare(case):
    folder=AREA/case;folder.mkdir(exist_ok=True,parents=True)
    _,dates,rows,raw,posts,size,pins=load(case)
    cfg=configuration(case,dates);(folder/'public.cfg').write_bytes(encode(cfg))
    qs=schedule(dates,posts,raw);(folder/'schedule').write_bytes(encode(qs))
    facts=[]
    for e in sorted({q[1] for q in qs}):
        (folder/f'public-{e}.cfg').write_bytes(encode(configuration(case,dates[:e])))
        inp=auth_packet(case,dates,raw,rows,e)
        rawdoc=encode(inp);data,codec=compress(inp,major=True)
        (folder/f'source-{e}').write_bytes(data)
        facts.append(dict(epoch=e,n=dates[e-1],raw_payload_bytes=sum(map(len,inp[2])),source_cbor=len(rawdoc),source_bytes=len(data),
                          codec=codec,sha256=sha256(data).hexdigest(),held_raw=raw.at(dates[e-1]).root.hex()))
    return cfg,qs,facts
