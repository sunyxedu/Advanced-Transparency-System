"""Measure reversible checksum-specific controls on both sides of the same real 49k service."""

import argparse
import json
from pathlib import Path
from time import perf_counter

from build_byte_row_projection import ROOT
from go_checksum_transport import strongest,restore
from multihead_repair_receiver import transport


def run(k):
    base=ROOT/'go49152/budget';service=base/(str(k)+'-service');results={}
    for name,original in [('literal',service/'literal'),('mixed',base/(str(k)+'.warm'))]:
        obj=transport(original.read_bytes());start=perf_counter();data,method=strongest(obj)
        file=service/('structured-'+name)
        prior=file.read_bytes() if file.exists() else data
        assert restore(transport(prior))==restore(transport(data))==obj
        if len(prior)<len(data):data=prior;method='retained-verified-checksum'
        file.write_bytes(data);results[name]=dict(wire=len(data),method=method,seconds=perf_counter()-start)
        print(name,results[name],flush=True)
    (service/'checksum-controls.json').write_text(json.dumps(results,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('k',type=int);run(p.parse_args().k)
