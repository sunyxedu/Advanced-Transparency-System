"""Fully cold genuine receipt panels, with identical raw inputs and matched stock/FRI transports."""

from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import batch_spine_receipt_read as api
import batch_spine_source as seed
from build_ordered_catalog_cut_source import AREA as CUT
from check_batch_spine_receipt import trust_config
from check_matched_vindex_pages import save_report
from check_source_receipt_transport import AREA as FRI,BIN,prepared
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import decode,encode
from ordered_catalog_cold_crossover import best,unpack
from packed_digit_runs import require
from rank_page_cover import Directory


HERE=Path(__file__).resolve()


def cold(cfg,q,payload):
    parts,host,notes,image,transport=cfg
    tag,cert,sig,proofs=unpack(payload)
    require(tag==b'SpCold02' and len(proofs)==1,"different original source transfer")
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'receipt';path.write_bytes(cert)
        if cert.startswith(b'SrcFri'):
            dst=Path(tmp)/'decoded'
            run([transport,'verify','packet','batch',image,path,dst],check=True,capture_output=True)
            journal=dst.read_bytes()
        else:journal=verified_journal(host,image,path)
    signed=seed.bind(journal,Trust(*parts),sig,notes,compact=True)
    return [signed,api.read(journal,q,proofs[0])]


def panels():
    job=seed.prepare('sabre',464);archive=api.provision(job)
    folder=seed.AREA/'sabre464';receipt=(folder/'receipt').read_bytes()
    require(seed.stock_journal(folder/'receipt')==job.expected,"uncertified large batch-spine role")
    variants=prepared(receipt)
    cfg=[*trust_config('sabre'),str(BIN)]
    raw=Directory(TreeHash,True)
    for v in job.records:raw.append_leaf(TreeHash.leaf(v))
    prior=json.loads((Path('tmp/frequency-bank-source-2026-11-25/sabre464/crossover/complete.json')).read_bytes())
    report={}
    for label in ('absence','historical-single','hot-all','late-short-window','latest-real-raw'):
        original=CUT/'sabre464'/'crossover'/label
        q=decode((original/'query').read_bytes());signature=unpack((original/'cut.wire').read_bytes())[2]
        evidence=api.evidence(job,archive,raw,q)
        signed=seed.bind(job.expected,job.original.trust,signature,job.original.notes,compact=True)
        truth=[signed,api.read(job.expected,q,evidence)]
        sha=sha256(encode(truth)).hexdigest()
        require(sha==prior[label]['answer_sha256'],"different earlier exact returned body")
        native=json.loads((FRI/'sabre464'/label/'report.json').read_bytes())['controls']
        controls={name:(a['bytes'] if name=='raw' else {k:v['bytes'] for k,v in a['forms'].items()})
                  for name,a in native.items()}
        cells={}
        for form in ('original','forward','positions'):
            fmt,cert,compressed=variants[form]
            data,framing=best([b'SpCold02',cert,signature,[evidence]],compressed)
            with TemporaryDirectory() as name:
                d=Path(name);(d/'cfg').write_bytes(encode(cfg));(d/'request').write_bytes(encode(q))
                begin=perf_counter()
                got=run([sys.executable,HERE,'cold',d/'cfg',d/'request'],cwd=d,input=data,capture_output=True)
                require(got.returncode==0,got.stderr.decode()[-850:])
                require(sha256(got.stdout).hexdigest()==sha,"stock external verifier returned other old bytes")
                cells[form]=dict(bytes=len(data),fresh_wall_s=perf_counter()-begin,layout=fmt,framing=framing,
                                 real_answers=len(truth[1]),receipt_raw=len(cert),transported_sha256=sha256(data).hexdigest())
        report[label]=dict(spine=cells,other=controls,answer_sha256=sha,external_size=signed)
    save_report(folder/'large-cold.json',report)
    print({name:(d['spine']['positions']['bytes'],d['other']['fq']['positions'],d['other']['raw']) for name,d in report.items()},flush=True)


if __name__=='__main__':
    if sys.argv[1:] and sys.argv[1]=='cold':
        cfg,q=map(lambda path:decode(Path(path).read_bytes()),sys.argv[2:])
        sys.stdout.buffer.write(encode(cold(cfg,q,sys.stdin.buffer.read())))
    else:panels()
