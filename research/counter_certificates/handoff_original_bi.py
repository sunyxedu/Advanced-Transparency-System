"""Discharge the unmodified BI guest's one CARRY assumption by already-checked stateful original replay, then run the exact issuer."""

from pathlib import Path
import json
from types import SimpleNamespace
import subprocess

import binary_historical_control as binary
import fork_checkpoint as carry
import nested_postings as hist
from packed_digit_runs import require


ORIGINAL=Path('tmp/horizon-projection-2026-11-21')
TOOL=Path('tmp/large-original-source-2026-11-22/target/release/check_language_native_issuer')


def check(trust,frames,tree,source_journal,expected_end,scratch):
    class ArchiveView:
        count=tree.n
        @staticmethod
        def at(size):
            require(size in tree.roots,'missing an actual original raw publication')
            return SimpleNamespace(root=tree.roots[size],subroot=tree.subroot)
    p=trust.rules();archive=binary.Archive(p,trust,ArchiveView(),SimpleNamespace(stop=tree.n))
    for i,m in enumerate(frames,1):
        previous=archive.states[-1];public=m.statement();clock=carry.append(previous.vm,public)
        transcript,_=archive.base.ingest(m,tuple((k,hist.Node(ref)) for k,ref in m.rows),public)
        state=archive.base.state
        archive.directory.append_leaf(binary.record(p,i,state,clock))
        archive.states.append(binary.Endpoint(i,state,clock,archive.directory.root()));archive.tapes.append(transcript)
    tape,wanted=archive.job()
    require(archive.states[-1]==expected_end and source_journal==carry.source_journal(trust.policy,tree.n,len(frames),expected_end.vm),
            'different original expected issuer output or checked source')
    (scratch/'native.input').write_bytes(tape);(scratch/'native.source').write_bytes(source_journal)
    program=(ORIGINAL/'final-binary_issuances.id').read_text().strip()
    run=subprocess.run([TOOL,program,ORIGINAL/'final-binary_issuances.bin',scratch/'native.input',trust.raw_image.hex(),
                        scratch/'native.source',scratch/'native.output'],capture_output=True)
    require(run.returncode==0,'actual original BI execution failed: '+run.stderr.decode()[-400:])
    require((scratch/'native.output').read_bytes()==wanted,'actual original BI journal differs from requested state')
    return json.loads(run.stdout)
