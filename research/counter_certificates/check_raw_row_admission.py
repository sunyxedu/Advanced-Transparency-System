"""Check the zero-receipt and mixed-receipt cases against real original log programs."""

from hashlib import sha256
import json
from pathlib import Path

from build_raw_row_projection import ROOT,ID,HOST
from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
import external_prefix_caps as caps
from partial_wasm_guard import ROOT as GUARDS
import raw_row_projection as rows
from row_projection_transport import layout,restore
import shared_window_genesis_head as signed


def main():
    reports={}
    for case,n in [('go',144),('sabre',464)]:
        s=obtain(case,n);dates=[v.size for v in s.views['ordinary'][1:]]
        schedule=[[] for _ in range(n)]
        if case=='sabre':schedule[0]=caps.decode((GUARDS/'sabre464/b3657/schedule').read_bytes())[0]
        entries,_,journal,table,_=rows.prepare(s.raw,schedule)
        if case=='sabre':assert journal==(ROOT/'sabre464/dense.verified').read_bytes()
        sig=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
        for role in ('ordinary','grouped'):
            qs=questions(s,role,False);answers=wanted(s,qs);positions={i for out in answers for i,_ in out}
            receipt=(ROOT/'sabre464/dense.receipt').read_bytes() if table.count else b''
            obj=rows.build_delivery(entries,s.raw,table,n,positions,dates,qs,sig,receipt,reuse_outputs=0)
            canonical=restore(layout(obj,qs),qs,expected_dates=dates);assert canonical==obj
            guard=GUARDS/case/'guard'/'check'
            profile=json.loads((guard.parent/'profile.json').read_bytes())
            assert profile['policy']==s.trust.policy.hex() and profile['sha256']==sha256(guard.read_bytes()).hexdigest()
            # A missing stock verifier path would fail immediately if any all-visible row invoked it.
            host=HOST if table.count else Path('tmp/raw-row-projection-2026-11-23/no-such-verifier')
            got,work=rows.read(s.trust,role,dates,qs,canonical,ID.read_text().strip(),host,guard,s.notes)
            assert tuple(got)==tuple(answers) and work['certified_rows']==table.count
            reports[case+'-'+role]=work
    (ROOT/'admission.json').write_text(json.dumps(reports,indent=2)+'\n');print(reports)


if __name__=='__main__':main()
