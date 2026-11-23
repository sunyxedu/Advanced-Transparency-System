"""Try malformed original cuts, candidate groups, and a false birth against the actual sparse RV32 guest."""

import json
import os
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from build_raw_gap_guest import HOST, SDK
from cochange_checkpoint import AREA
from cochange_step_certificate import material
from packed_digit_runs import require


def main():
    env = {**os.environ, "RISC0_SERVER_PATH": str(SDK / "sdk/r0vm"), "RAYON_NUM_THREADS": "4"}
    env.pop("RISC0_DEV_MODE", None)
    report = {}
    for epoch in (3, 4):
        _, _, _, _, journal, job, source, steps = material(epoch)
        with TemporaryDirectory() as root:
            input_path, target = Path(root) / "input.bin", Path(root) / "out.bin"
            def execute(label, data, valid):
                input_path.write_bytes(data)
                check = subprocess.run([HOST, "execute", AREA / "continuation.bin", input_path, target, source],
                                       env=env, capture_output=True)
                require((check.returncode == 0) == valid and (not valid or target.read_bytes() == journal),
                        "unexpected native execution result for " + label)
                report[f"{epoch}/{label}"] = check.stdout.decode().strip() if valid else "rejected"
            execute("genuine", job, True)
            if epoch != 4:
                continue
            def changed(index):
                return job[:index] + bytes([job[index] ^ 1]) + job[index+1:]
            first = steps[0]
            for label, offset in {
                "old source journal": 8 + 32 + 176 + 42,
                "old protected state": 8 + 32 + 176 + 362 + 8,
                "one native raw tile": first["frame_offset"] + 8,
                "one source key": first["rows_offset"],
                "old sparse AVL value": first["nodes_offset"] + 4 + 41 + 32 + 4,
                "sibling of original issue": len(job) - 1,
            }.items():
                execute(label, changed(offset), False)
            a, b = first["existing_hints"][0]
            execute("wrong extant group", job[:a] + pack(">Q", 99999) + job[a+8:], False)
            execute("wrong birth with valid singleton update", job[:a] + pack(">Q", 2**64-1) + b"\0" + job[b:], False)
            execute("unparsed extra input", job + b"x", False)
    (AREA / "go20-144/guest-check.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
