"""Execute the identical successor adapter conditionally at the real 49,152 sumdb prefix and validate the four query cohorts."""

from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from check_alphabetic_menu_large import sha_meter
from check_flat_sorted_source import env
from check_run_large_queries import distinct_routes
import external_prefix_caps as caps
import flat_sorted_source as flat
from measure_run_source_controls import COST,large_source
from shared_window_service import read_questions
import shared_window_codec as codec
import single_successor_source as source
import single_successor_service as service
from snapshot_hash_archive import Archive


def run():
    s=large_source()
    raw_area=Path('tmp/run-source-control-2026-11-22/go49152/control')
    original=raw_area/'BH.journal'
    bh=original.read_bytes();native=(raw_area/'ordinary.journal').read_bytes()
    bimage=(source.BH/'approved/flat_sorted_source.id').read_text().strip()
    valid=flat.bind('ordinary',s.trust,s.images['ordinary'],native,bh,s.signature,s.notes)
    arc=Archive();flat.Material(s,arc)
    collector={}
    tasks=Path('tmp/go-scaled-direct-2026-11-22')
    base=source.ROOT/'go49152'
    for mode in source.NAMES:
        a,tape,expected=source.witness(arc,bimage,bh,mode)
        dst=base/mode;dst.mkdir(parents=True,exist_ok=True)
        (dst/'input').write_bytes(tape);(dst/'expected').write_bytes(expected)
        with (dst/'conditional.log').open('w') as f:
            subprocess.run([COST,source.ROOT/('optimal-approved' if mode=='optimal' else 'approved')/'successor_source.bin',dst/'input',dst/'executed',bimage,original],
                           stdout=f,stderr=f,env=env(Path('tmp'),8),check=True)
        assert (dst/'executed').read_bytes()==expected
        current=source.Approved(valid,mode,len(a.rows),len(a.names),expected[-64:-32],expected[-32:])
        metrics={}
        for name in ['certified-128-dense','previous-210','mixed-256','tip-single']:
            q=read_questions(codec.decode((tasks/name/'request').read_bytes()))
            gold=caps.decode((tasks/name/'golden').read_bytes())
            packet=service.build(s,a,'ordinary',q,mode)
            wire=codec.encode(packet)[0];(dst/(name+'.wire')).write_bytes(wire)
            with distinct_routes(),sha_meter() as meter:
                rows,effort=service.read(current,q,codec.decode(wire))
            assert [sha256(caps.encode(row)).digest() for row in rows]==gold
            metrics[name]=dict(warm_bytes=len(wire),verify_sha_blocks=meter['blocks'],work=effort,
                               wire_sha256=sha256(wire).hexdigest(),questions=len(q))
        stat={k:int(v)for k,v in re.findall(r'(user_cycles|segments)=(\d+)',(dst/'conditional.log').read_text())}
        collector[mode]=dict(**stat,private_bytes=len(tape),expected_journal_sha256=sha256(expected).hexdigest(),cohorts=metrics)
        print(mode,stat,metrics,flush=True)
    (base/'conditional.json').write_text(json.dumps(dict(authority='Computed BH terminal at genuine signed sumdb prefix. Only 0,16,20,128 original issuer roots previously available. Conditional native executions produce no new 49k receipt.',
        signed_size=valid.native[2],source_records=valid.anchor.last.size,profiles=collector),indent=2)+'\n')


if __name__=='__main__':run()
