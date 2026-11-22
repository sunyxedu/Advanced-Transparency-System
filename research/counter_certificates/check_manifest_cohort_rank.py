"""Compare original-directory and raw-source rank proofs on identical lexical and whole-frame cohorts."""

import argparse
import json
from pathlib import Path

from check_manifest_row_column import scenarios
from check_shared_window_service import open128, wanted
import external_prefix_caps as caps
import rank_batch_service as directory
import rank_source_windows as mapper
import shared_manifest_source as source
import shared_window_codec as transport
from shared_window_service import release


def run(case, family, root, *, columns=False):
    data=open128(case,temporary=root)
    frames=source.from_binary_job(data.trust,(data.graph/"ordinary/binary.input").read_bytes())
    bare=root/"recursive-source-2026-11-20"/("source-"+case)/str(len(frames))/"source.receipt"
    carry=source.authenticate(data.trust,bare,data.host)
    contexts={k:len(caps.encode([f.read_bytes(),data.signature])) for k,f in data.receipts.items()}
    contexts["mapper"]=len(caps.encode([bare.read_bytes(),data.signature]))
    reports={}
    def price(packet,context,stats):
        wire,_=transport.encode(packet)
        return transport.decode(wire),dict(cold=len(wire)+contexts[context],transport=len(wire),
                                          context=contexts[context],prover=stats)
    for name,ordinary in scenarios(data,"ordinary",frames,include_all=False,
                                   suffix_cohorts=family in ("suffix","isolated"),prefix_cohorts=family=="prefix"):
        if family=="isolated":
            ordinary=ordinary[:int(name.split("-")[-1])]
        queries={"ordinary":ordinary}
        queries["grouped"]=[[*q[:-1],release("grouped",data.views["grouped"][q[0]])[2]] for q in ordinary]
        target=tuple(wanted(data,ordinary))
        prices={}
        original,counts=directory.build(data,ordinary)
        proof,prices["directory"]=price(caps.decode(original),"ordinary",counts)
        got,stats=directory.read(data.sources["ordinary"],ordinary,caps.encode(proof))
        assert got==target and counts["cost"]==stats["bytes"]-stats["table_bytes"]
        prices["directory"]["reader"]=stats
        original,counts=mapper.build(data,ordinary)
        proof,prices["mapper"]=price(original,"mapper",counts)
        for kind,rows in queries.items():
            got,stats=mapper.read(kind,carry,data.signature,rows,proof,data.notes)
            assert got==target and counts["cost"]==stats["bytes"]-stats["table_bytes"]
        prices["mapper"]["reader"]=stats
        if columns:
            import rank_column_sessions as column
            for kind,rows in queries.items():
                packet,counts=column.prepare(data,None,rows,kind)
                proof,prices["column-"+kind]=price(packet,kind,counts)
                got,stats=column.read(kind,data.sources[kind],rows,proof)
                assert got==target and counts["cost"]==stats["bytes"]-stats["table_bytes"]
                prices["column-"+kind]["reader"]=stats
        reports[name]=dict(requests=len(ordinary),cells=sum(map(len,target)),
                           returned_positions=len({p for answer in target for p,_ in answer}),prices=prices)
    return dict(case=case,family=family,contexts=contexts,reports=reports)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("family",choices=("prefix","suffix","epoch","isolated"))
    p.add_argument("--temporary",type=Path,default=Path("tmp"))
    p.add_argument("--columns",action="store_true")
    args=p.parse_args()
    print(json.dumps(run(args.case,args.family,args.temporary,columns=args.columns),sort_keys=True))
