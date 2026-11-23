"""Pay for verifying the complete original 49k source once, then retain only its checked projection journal."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from build_byte_row_projection import ROOT,ID
from byte_row_projection import decode_plan,prepare
from check_byte_row_projection import ENTRY,guards
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARDS
from shared_window_service import read_questions
import shared_window_codec as codec
import shared_window_genesis as genesis


def main():
    n=49152;data=Path('tmp/go-scaled-direct-2026-11-22');d=ROOT/'go49152';s=obtain('go',n)
    store,trust,_,wasm,driver,go=config('go');dates=[v.size for v in s.views['ordinary'][1:]]
    plans=caps.decode((GUARDS/'byte-planner/go49152.cbor').read_bytes());raw_packet=(data/'installed.wire').read_bytes()
    sig,original,transmitted=genesis.unpack(raw_packet,n);require(transmitted is None,'expected installed original WASM')
    qs={}
    for name in ('tip-single','mixed-256','previous-210'):
        qs[name]=read_questions(codec.decode((data/name/'request').read_bytes()))
    # Deliberately charge receipt-free genesis, genuine mapper execution and the information
    # giving the intended projection. A malicious plan is just untrusted setup advice.
    from byte_row_projection import encode_plan
    shapes=[encode_plan(len(r),plan) for r,plan in zip(original,plans,strict=True)]
    offer,kind=best_transport([b'BYsetup1',shapes]);tag,decoded=transport(offer)
    require(tag==b'BYsetup1' and len(decoded)==n,'unrelated byte installation')
    ask=[r for group in qs.values() for r in group]
    start=perf_counter();gold,stats=genesis.read_rows(trust,'ordinary',dates,ask,sig,original,driver,wasm,go,transport_batch=256)
    plan=[decode_plan(len(r),shape) for r,shape in zip(original,decoded,strict=True)]
    native=prepare(original,plan,dates)
    require(native.journal==(d/'complete.journal').read_bytes(),'installation did not reproduce the original-byte relation')
    (d/'local-installed.journal').write_bytes(native.journal);elapsed=perf_counter()-start
    bank={};cursor=0;guard,_=guards('go',True)
    for name,requests in qs.items():
        area=(d/('local-'+name)).resolve();area.mkdir(exist_ok=True)
        (area/'req').write_bytes((data/name/'request').read_bytes());(area/'dates').write_bytes(caps.encode(dates))
        (area/'warm').write_bytes((d/(name+'.projection')).read_bytes())
        want=caps.encode([sha256(caps.encode(v)).digest() for v in gold[cursor:cursor+len(requests)]]);cursor+=len(requests)
        require(want==(data/name/'golden').read_bytes(),'different direct historical answers')
        with TemporaryDirectory() as temp:
            work=Path(temp)
            for src in (store/'trust',guard,guard.parent/'profile.json',go,ID):
                link=work/src;link.parent.mkdir(exist_ok=True,parents=True);link.symlink_to(src.resolve())
            (work/'installed.journal').symlink_to((d/'local-installed.journal').resolve())
            pending=subprocess.run([sys.executable,ENTRY,'read','go',str(n),'--area',area,'--role','ordinary','--variant','warm','--sparse-predicate'],
                                   cwd=work,capture_output=True)
            if pending.returncode:raise RuntimeError(pending.stderr.decode())
            require(pending.stdout==want,'public-only installed observation disagrees with original raw replay')
            bank[name]=dict(wire_bytes=(area/'warm').stat().st_size,**json.loads(pending.stderr))
    require(cursor==len(gold),'uncompared origin answers')
    result=dict(authorization='authenticated local complete original replay and explicit shape advice',
         raw_packet_bytes=len(raw_packet),projection_advice_bytes=len(offer),projection_advice_codec=kind,
         charged_installation_bytes=len(raw_packet)+len(offer),retained_source_journal_bytes=len(native.journal),
         full_genesis_check_seconds=elapsed,signed_size=stats['external_signed_size'],native_frames=stats['native_frames'],
         issued_pins_checked=stats['old_auxiliary_pins'],cases=bank)
    (d/'local-installation.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':main()
