"""Measure actual cold historical responses against equal-origin, equal-query sources and full original answers."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_shared_window_service import wanted
from check_successor_service import isolated
import external_prefix_caps as caps
from native_crossover_reader import carriage
from shared_window_service import read_questions
import shared_window_codec as codec
import single_successor_service as service
import single_successor_source as source


def run(case, n, dest):
    s, index, folder, _, _, parent = source.stage(case,n,'global')
    cert = (folder/'receipt').read_bytes()
    summary = {}
    for kind in ('ordinary','grouped'):
        result = {}
        for name in ('sparse','popular','historical'):
            original = folder/'queries'/kind/name
            qfile = original/'request'
            q = read_questions(codec.decode(qfile.read_bytes()))
            market = {}
            for name2 in ('global','per-key'):
                old = json.loads((folder.parent/name2/'verified-sessions.json').read_bytes())[kind][name]
                market[name2] = old['bytes']
            truth = wanted(s,q)
            local = dest/case/kind/name
            local.mkdir(parents=True, exist_ok=True)
            for mode in ('rolling-fixed','rolling'):
                proof = service.build(s,index,kind,q,mode)
                old = compact_claim(kind,s.sources[kind],q)
                value = [b'QXsucc01',cert,s.signature,[0,parent,old,proof]]
                sw,br,_ = carriage(value)
                wire = min((sw,br),key=len)
                target = local/(mode+'.wire')
                target.write_bytes(wire)
                verified = isolated(case,kind,qfile,target)
                assert verified.returncode == 0, verified.stderr[-800:]
                assert verified.stdout == caps.encode(truth)
                if name == 'sparse':
                    bad = isolated(case,kind,original/'incorrect-old-request',target)
                    assert bad.returncode != 0
                body = proof[-1]
                market[mode] = dict(cold=len(wire),sw=len(sw),brotli=len(br),triples_headers_seeds=len(body[1]),
                                    siblings=len(body[2])//32,raw_bodies=len(body[3]),wire_sha256=sha256(wire).hexdigest())
            result[name] = dict(queries=len(q),answer_sha256=sha256(caps.encode(truth)).hexdigest(),routes=market)
            print(case,kind,name,market,flush=True)
        summary[kind] = result
    (dest/case/'checked.json').write_text(json.dumps(summary,indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('size',type=int)
    parser.add_argument('dest',type=Path)
    args = parser.parse_args()
    run(args.case,args.size,args.dest)
