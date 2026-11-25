"""Recover each old batch-spine head from its own CARRY origin and price the five known Sabre windows."""

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path

from batch_spine_service import Archive
import batch_spine_receipt_read as api
import batch_spine_source as source
from build_ordered_catalog_cut_source import AREA as CUT
from carry_splice_reader import unpack as delta
from check_carry_splice_source import assets
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from laminar_rank_source import source_rows
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_cold_public import decode_increasing


def run(case,n):
    job=source.prepare(case,n);directory=source.AREA/(case+str(n));journal=(directory/'journal').read_bytes()
    require(journal==job.expected,'wrong executed source')
    _,_,cfg,_,dates,*_=assets(case)
    realname=case+str(dates[-1]);frame_dir=Path('tmp/rolling-carry-catalog-2026-11-25')/realname
    history=Archive(1);frames=[];references=[]
    for cut in job.cuts[1:]:
        tag,_,receipt,end,cols,words,tiles,_,signed=delta((frame_dir/f'{cut.epoch}.delta').read_bytes())
        require(tag==b'CATdelta1' and end==cut.end,'unrelated original old issuance')
        frames.append([end,cols,words,tiles])
        native,external=source_rows(cfg,[receipt,signed,frames])
        require(native[-1][:2]==(cut.end,cut.raw),'old separately issued raw state differs')
        actual=history.publish(end,{key:decode_increasing(encoded) for key,encoded in cols})
        require(actual.wire()==cut.head() and actual.root==cut.root(),'different backward head from its own original certified prefix')
        references.append(dict(epoch=cut.epoch,size=cut.end,external=external,parent_bytes=len(receipt),
                               parent_sha256=sha256(receipt).hexdigest(),head_sha256=actual.root.hex()))
    report=dict(case=case,end=n,separately_verified_original_parents=references)
    if case=='sabre' and n==464:
        raw=Directory(TreeHash,True)
        for rec in job.records:raw.append_leaf(TreeHash.leaf(rec))
        fq=Path('tmp/frequency-bank-source-2026-11-25/sabre464/crossover')
        preceding=json.loads((fq/'complete.json').read_bytes())
        screen={}
        for label,old in preceding.items():
            root=CUT/'sabre464'/'crossover'/label
            q=decode((root/'query').read_bytes());signature=unpack((root/'cut.wire').read_bytes())[2]
            signed=source.bind(journal,job.original.trust,signature,job.original.notes,compact=True)
            p=api.evidence(job,history,raw,q);answers=api.read(journal,q,p)
            require(sha256(encode([signed,answers])).hexdigest()==old['answer_sha256'],'different signed native original answer')
            marginal,codec=best_transport([b'SpCold02',signature,[p]])
            suffix=len(marginal)+8
            controls={'frequency':old['complete_bytes'],**{k:v['bytes'] for k,v in old['controls'].items() if 'bytes'in v}}
            screen[label]=dict(returned=len(answers),original_payload=sum(len(rec) for _,rec in answers),held_opening=len(encode(p)),
                    actual_unsigned_marginal_with_separator=suffix,codec=codec,frequency_marginal=old['selected_suffix_bytes'],
                    original_answer_sha256=old['answer_sha256'],actual_preexisting_complete_best=controls,
                    maximum_compressed_receipt_for_strict_split_improvement={k:length-suffix-1 for k,length in controls.items()})
        report['unsealed_464_query_suffix']=screen
    (directory/'old-source-controls.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,n,len(references),{k:v['actual_unsigned_marginal_with_separator'] for k,v in report.get('unsealed_464_query_suffix',{}).items()},flush=True)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('case',choices=('sabre','go'));p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
