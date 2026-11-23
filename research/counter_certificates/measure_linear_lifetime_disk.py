"""Measure the physical archive and the exact random accesses used by a historical prover."""

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_lifetime_transpose import AREA
import external_prefix_caps as wire
from lifetime_stable_control import Stable
from lifetime_transpose import check_birth, verify
from linear_lifetime_archive import LinearHistory
from linear_lifetime_disk import Disk, StableDisk, pack_seekable, pack_stable
from packed_digit_runs import require


def measure(case,n):
    path = AREA / (case+str(n)+'-events.cbor')
    tag,_,raw,epochs,lives = wire.decode(path.read_bytes())
    require(tag==b'LTbench1','wrong original source fixture')
    previous = json.loads((AREA/(case+str(n)+'-replay.json')).read_text())
    require(raw.hex()==previous['source_root'],'fixture does not match raw source')
    events = defaultdict(list)
    for a,_,key,head in lives:
        events[a].append((key,head))
    h = sha256()
    for t in range(epochs):
        h.update(wire.encode(sorted(events[t])))
    require(h.hexdigest()==previous['events_sha256'],'unexpected original head versions')
    keys = sorted({key for _,_,key,_ in lives})
    never = sha256(b'LHD absent control').digest()
    require(never not in keys,'absent control is in source')
    rng = Random(129)
    qs = []
    current = {}
    for t in range(epochs):
        current.update(events[t])
        hot = rng.choice(events[t])[0] if events[t] else never
        qs.append([(key,current.get(key)) for key in (hot,rng.choice(keys),never)])
    out = {}
    for method,constructor,pack,disk_type in [('stable',Stable,pack_stable,StableDisk),
                                               ('linear',LinearHistory,pack_seekable,Disk),
                                               ('linear-density',lambda n,l: LinearHistory(n,l,density_aware=True),pack_seekable,Disk)]:
        begin = process_time()
        publisher = constructor(epochs,lives)
        build = process_time()-begin
        begin = process_time()
        blob = pack(publisher)
        pack_cpu = process_time()-begin
        archive = AREA/(case+str(n)+'-'+method+'.seek')
        archive.write_bytes(blob)
        checks = rows = path_words = peak_reads = peak_bytes = 0
        begin = process_time()
        with archive.open('rb') as file:
            disk = disk_type(file)
            opening_bytes = disk.read_bytes
            for t,batch in enumerate(qs):
                held = publisher.roots[t]
                require(disk.root(t)==held,'different old checkpoint')
                for k,expected in batch:
                    b0,r0 = disk.read_bytes,disk.reads
                    point = disk.open(t,k)
                    if point:
                        found = verify(held,k,point)
                        path_words += len(point[2])
                    else:
                        found = None
                        born = check_birth(len(keys),publisher.births.root(),k,disk.birth_open(k))
                        require(born is None or t<born,'key missing despite earlier birth')
                    require(found==expected,'different true historic head')
                    checks += 1
                    rows += disk.read_bytes-b0
                    peak_reads = max(peak_reads,disk.reads-r0)
                    peak_bytes = max(peak_bytes,disk.read_bytes-b0)
        timing = process_time()-begin
        joins = publisher.joins if method!='stable' else len(publisher.native.pairs)
        out[method] = dict(archive_bytes=len(blob),archive_sha256=sha256(blob).hexdigest(),
            joins=joins,open_bytes=opening_bytes,checks=checks,bytes_per_point=rows/checks,
            max_point_read_bytes=peak_bytes,max_point_read_calls=peak_reads,total_present_siblings=path_words,
            build_cpu=build,pack_cpu=pack_cpu,checked_read_cpu=timing)
        print(case,method,out[method],flush=True)
    (AREA/(case+str(n)+'-seek.json')).write_text(json.dumps(out,indent=2)+'\n')


if __name__ == '__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','argon'))
    a=p.parse_args()
    measure(a.case,{'go':49152,'sabre':8192,'argon':24576}[a.case])
