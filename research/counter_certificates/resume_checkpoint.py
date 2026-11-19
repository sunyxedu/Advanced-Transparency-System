"""Create and read prefixes that bind an actually resumed source machine to the original directory."""

from dataclasses import dataclass
import json
import subprocess

import checkpoint_service as service
from ct_semantic_index import verified_journal
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Endpoint:
    state:service.State
    machine:bytes


def certified_pairs(resume_host,source_id,host,work_image,policy,mode,pairs):
    require(bool(pairs),"empty paired receipt history")
    sources=[s for s,_ in pairs]
    verdict=subprocess.run([resume_host,"verify",source_id,*sources],capture_output=True,text=True,check=True)
    end=json.loads(verdict.stdout)
    state=service.genesis(mode)
    for directory,receipt in pairs:
        source=(directory/"journal").read_bytes()
        packet=verified_journal(host,work_image,receipt)
        require(len(source)==124 and source[:40]==b"CPSRC001"+policy and int.from_bytes(source[40:48],"big")==state.size
                and len(packet)==317 and packet[:132]==b"CPWORK01"+source,"different proved raw occurrence stream")
        step=packet[132:]
        require(step[:41]==b"CPSTEP01"+policy+bytes([mode]) and step[41:113]==state.encode(),"disconnected directory step")
        expected=state.size+int.from_bytes(source[48:56],"big")
        state=service.State.decode(step[113:])
        require(state.size==expected,"different raw end size")
    require(end["covered"]==state.size,"different complete source chain")
    return Endpoint(state,bytes.fromhex(end["post"]))
