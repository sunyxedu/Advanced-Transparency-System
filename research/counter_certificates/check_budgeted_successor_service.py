"""Price complete provider inputs and source-qualified history responses for separate cache and replay budgets."""

import argparse
from copy import copy
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from alphabetic_source import compact_claim
from budgeted_successor_archive import catalogue, decode, encode, open_catalogue, regular, spans_for
from check_shared_native_histories import querysets
from check_shared_successor import material
from check_shared_successor_cold import detached
import external_prefix_caps as caps
import extended_successor as chain
from native_crossover_reader import carriage
import shared_chronology_evidence as raw
import shared_successor_queries as service
from shared_window_service import pack_questions,release
import shared_window_codec as codec
from snapshot_window_service import parameters


def run(case,n,area):
    area = area/(case+str(n))
    area.mkdir(parents=True,exist_ok=True)
    data,index,parent,cert,_,_ = material(case,n)
    catfile = area/'coordinates'
    catfile.write_bytes(catalogue(index))
    common = open_catalogue(catfile.read_bytes(),n)
    settings = [(0,0,1),(1,0,1),(0,15,8),(1,15,8),(7,15,8),(7,63,32)]
    report = dict(raw_rows=n,raw_body_bytes=sum(map(len,data.raw)),common_posting_file=catfile.stat().st_size,
                  source_receipt=cert.stat().st_size if cert else None,archives={},queries={})
    variants = {}
    for b,t,c in settings:
        selected = regular(index,b)
        token = f'b{b}-t{t}-c{c}'
        archive,counts = encode(index,selected,t,c)
        file = area/(token+'.arc')
        file.write_bytes(archive)
        view,picks,meter = decode(common,file.read_bytes())
        assert picks==selected
        variants[token] = b,view,picks,meter
        report['archives'][token] = dict(bytes=len(archive),**counts)
    old = data.sources['ordinary']
    for name,(q,gold) in querysets(data,case,n).items():
        req = area/(name+'.request')
        req.write_bytes(codec.encode(pack_questions(q))[0])
        problem,header = service.prepare(data,index,'ordinary',q)
        ids = sorted({old[1].index,*(item[0] for item in q)})
        views = {i:data.views['ordinary'][i] for i in ids}
        size,h,_ = release('ordinary',views[old[1].index])
        normalized,pins = parameters('ordinary',old,views,q,size,h)
        known = {v.size:v.raw for v in views.values()}
        tail = compact_claim('ordinary',old,q) if cert else None
        results = {}
        identical = {}
        for token,(b,view,points,meter) in variants.items():
            p = copy(problem)
            p.index = view
            meter.update(dict.fromkeys(meter,0))
            start = perf_counter()
            body,work = chain.make(p,spans_for(p,points,b),data.raw,compact=True)
            elapsed = perf_counter()-start
            encoded = codec.encode([*header,body])[0]
            fingerprint = sha256(encoded).hexdigest()
            result = dict(generation_seconds=elapsed,warm=len(encoded),native_provider=meter.copy(),
                          transmitted_chain_steps=work['edges'],warm_sha256=fingerprint)
            if fingerprint in identical:
                result.update(identical[fingerprint])
            else:
                answers = chain.read(len(index.rows),len(index.names),index.occ.root(),index.term.root(),p.queries,n,
                                     lambda bodies:raw.verify(pins,known,bodies,header[2]),body)
                assert [sha256(caps.encode(answers[k,l,h,f])).digest() for k,l,h,f in normalized]==gold
                if cert:
                    value = [b'SCshare1',cert.read_bytes(),data.signature,[1,parent,tail,[*header,body]]]
                    sw,br,_ = carriage(value)
                    destination = area/(name+'-'+token+'.wire')
                    destination.write_bytes(min((sw,br),key=len))
                    checked = detached(case,'ordinary',req,destination)
                    assert checked.returncode==0,checked.stderr[-700:]
                    assert caps.decode(checked.stdout)==gold
                    result['cold'] = destination.stat().st_size
                identical[fingerprint] = dict(cold=result['cold']) if cert else {}
            results[token] = result
        assert results['b0-t0-c1']['warm_sha256']==results['b0-t15-c8']['warm_sha256']
        assert results['b1-t0-c1']['warm_sha256']==results['b1-t15-c8']['warm_sha256']
        report['queries'][name] = dict(count=len(q),methods=results)
    (area/'verified.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,n,'coordinates',report['common_posting_file'],'archives',
          {k:v['bytes'] for k,v in report['archives'].items()},flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('area',type=Path)
    args = p.parse_args()
    run(args.case,args.n,args.area)
