"""A held old checkpoint checks consistency of the entire issued calendar as well as original record chronology."""

from pathlib import Path
from time import process_time_ns

from batch_spine_source import IssueHash,bind,parse_journal,prepare,stock_journal
from batch_spine_step import norm
from build_batch_spine_step import ID
from check_backward_radix_frame import refuses
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency,verify_inclusion,inclusion_path
import batch_spine_source as source


def words(tape):
    require(type(tape) is bytes and len(tape)%32==0 and len(tape)<=32*65,"malformed historical consistency path")
    return tuple(tape[i:i+32] for i in range(0,len(tape),32))


def check(earlier,later,paths):
    oi,op,_,before,old_history=parse_journal(earlier)
    ni,np,_,after,new_history=parse_journal(later)
    require(oi==ni and op==np and before.profile==after.profile and before.epoch<=after.epoch
            and before.end<=after.end and before.slots<=after.slots and isinstance(paths,(list,tuple)) and len(paths)==2,
            "unrelated issued histories")
    require(before.epoch!=after.epoch or before==after,"inconsistent equal issued scope")
    origin,issues=paths
    verify_consistency(before.end,after.end,before.raw,after.raw,words(origin))
    verify_consistency(before.epoch+1,after.epoch+1,old_history,new_history,words(issues),tree=IssueHash)


def audit():
    area=Path('tmp/batch-spine-step-2026-11-25');fixture=prepare('sabre',464)
    step=bytes.fromhex(ID.read_text().strip());seed=bytes.fromhex(source.IMAGE.read_text().strip())
    raw=Directory(TreeHash,True)
    for v in fixture.records:raw.append_leaf(TreeHash.leaf(v))
    from check_version_page_service import load
    sample=load('sabre')[3]
    bank={}
    for end,path in ((16,source.AREA/'sabre16'/'receipt'),(56,area/'sabre16-56'/'receipt'),
                     (128,area/'sabre56-128'/'receipt'),(256,area/'sabre128-256'/'receipt'),(464,source.AREA/'sabre464'/'receipt')):
        if not path.exists():continue
        scope=(stock_journal(path) if end in (16,464) else norm(verified_journal(source.HOST,step.hex(),path),step,seed))
        s=parse_journal(scope)[3];require(s.end==end,"wrong genuine held source")
        signature=list(fixture.original.signed);signature[3]=list(consistency_path(sample.at(signature[1]),end))
        signed=bind(scope,fixture.original.trust,signature,fixture.original.notes)
        bank[end]=scope,path.stat().st_size,signed
    compared=False
    final=area/'sabre256-464'/'receipt'
    if final.exists() and 464 in bank:
        previous=norm(verified_journal(source.HOST,step.hex(),final),step,seed)
        require(previous==bank[464][0],"cumulative genesis and fully recursive receipts have different native history")
        compared=True
    out=[];bad=0
    for old,(before,_,_) in bank.items():
        a=parse_journal(before)[3]
        for end,(after,cert_bytes,signed) in bank.items():
            if end<old:continue
            b=parse_journal(after)[3]
            paths=[b''.join(consistency_path(raw.at(end),old)),
                   b''.join(consistency_path(fixture.history.at(b.epoch+1),a.epoch+1))]
            start=process_time_ns();check(before,after,decode(encode(paths)));cost=process_time_ns()-start
            for j in range(2):
                altered=paths.copy();altered[j]+=bytes(32);refuses(check,before,after,altered);bad+=1
            out.append(dict(old=old,new=end,raw_words=len(paths[0])//32,issue_words=len(paths[1])//32,
                            native_bytes=len(encode(paths)),independent_later_receipt_bytes=cert_bytes,
                            origin_signed_size=signed,held_pair_audit_cpu_ns=cost))
    # A sample already included at its first issued cutoff remains position-authentic at every later audited branch.
    owner=[]
    for e,end in enumerate(fixture.dates,1):
        c=fixture.cuts[e]
        positions=sorted({0,end//2,end-1})
        for p in positions:
            path=tuple(inclusion_path(raw.at(end),p))
            verify_inclusion(end,p,TreeHash.leaf(fixture.records[p]),c.raw,path)
            owner.append([end,p,len(path)])
    save_report(area/'public-audit.json',dict(enrolled=list(bank),audits=out,full_genesis_and_recursive_four_step_464_equal=compared,changed_audit_paths_rejected=bad,
                native_owner_inclusion=owner))
    print(len(bank),len(out),bad,"complete historical issuance and original-prefix checks",flush=True)


if __name__=='__main__':audit()
