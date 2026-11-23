"""Certify balance, original posting contents and learned owners at genuine pre-existing BI issuances."""

import argparse
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import shutil
from struct import pack
import subprocess

import binary_historical_control as binary
from build_raw_gap_guest import HOST, PINNED_RUSTC, SDK, VM
from check_cochange_source import AREA, data
from cochange_merkle_map import EMPTY, Ref, Session
from cochange_posting_index import Archive
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, verify_inclusion
from single_posting_merkle import Leaf


def build_guest(package, directory, output, sources):
    pkg = AREA / directory
    (pkg / "src").mkdir(exist_ok=True, parents=True)
    (pkg / "Cargo.toml").write_text(f'[package]\nname="{package}"\nversion="0.1.0"\nedition="2021"\n'
        '[dependencies]\nrisc0-zkvm={version="=3.1.0",default-features=false,features=["std"]}\n'
        '[workspace]\n[profile.release]\nopt-level=3\npanic="abort"\n')
    shutil.copyfile(VM / "Cargo.lock", pkg / "Cargo.lock")
    for source, name in sources:
        shutil.copyfile(VM / source, pkg / "src" / name)
    target = (AREA / "rv-target").resolve()
    env = {**os.environ, "RUSTC": str(PINNED_RUSTC), "CARGO_TARGET_DIR": str(target), "CARGO_BUILD_JOBS": "4",
           "CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS": "-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend=\"custom\""}
    machine = "riscv32im-risc0-zkvm-elf"
    subprocess.run(["cargo", "build", "--offline", "--release", "--target", machine, "--manifest-path", pkg / "Cargo.toml"],
                   check=True, env=env)
    image = subprocess.check_output([HOST, "pack", target / machine / "release" / package, AREA / (output + ".bin")],
                                    text=True).strip()
    (AREA / (output + ".id")).write_text(image + "\n")
    print(image)


def build():
    build_guest("cochange-issuance", "guest", "approved", [("diagnostics/cochange_certificate.rs", "main.rs")])


def native_map(node):
    if node is None:
        return
    if isinstance(node, Leaf):
        yield node.key, node.head
    else:
        yield from native_map(node.left)
        yield from native_map(node.right)


def seal_leaf(i, state):
    return TreeHash.leaf(b"CChist01" + pack(">Q", i) + state.root())


def produce(case, target):
    s, manifests, _ = data(case, 144 if case == "go" else 464)
    epochs = len(manifests)
    require(1 <= target <= epochs, "unavailable original issuance")
    native = s.receipts["ordinary"]
    parent = verified_journal(s.host, s.images["ordinary"], native)
    authority = bytes.fromhex(s.images["ordinary"])
    archive = Archive(s.trust.policy, s.trust.rules().scope)
    history = Directory(TreeHash, True)
    job = BytesIO()
    job.write(b"CCroot01" + authority + s.trust.policy + parent + pack(">I", target))
    def shape(ref):
        if ref != EMPTY:
            l, _, _, r = archive.nodes[ref]
            job.write(pack(">I", l.count))
            shape(l); shape(r)
    for i, m in enumerate(manifests, 1):
        old_view = s.ordinary.states[i]
        if i > target:
            job.write(binary.record(s.trust.rules(), i, old_view.state, old_view.vm))
            continue
        archive.append(m)
        state = archive.states[-1]
        entries = list(native_map(s.ordinary.native[i]))
        job.write(old_view.state.encode() + old_view.vm + pack(">I", len(entries)))
        for k, head in entries:
            job.write(k.to_bytes(32, "big") + head.encode()[1:])
        shape(state.owners)
        ordered = Session(store=archive.nodes)
        for _, ref in ordered.enumerate(state.groups):
            shape(Ref.read(ref))
        shape(state.groups)
        history.append_leaf(seal_leaf(i, state))
    claim = (b"CCseal01" + authority + sha256(parent).digest() + archive.states[-1].policy + archive.states[-1].scope
             + pack(">Q", target) + history.root())
    return s, manifests, archive, native, parent, history, job.getvalue(), claim


def bind(trust, image, prior, journal, signature, notes):
    r = Reader(journal)
    require(r.take(8) == b"CCseal01" and r.take(32).hex() == image and r.take(32) == sha256(prior).digest()
            and r.take(32) == trust.policy and r.take(32) == trust.rules().scope, "incorrect genuine cohort authority")
    end, root = r.number(8), r.take(32)
    r.done()
    source = bind_original(trust, prior, signature, notes)
    require(0 < end <= source[1].index, "unknown old source depth")
    return source, (end, root)


def bind_original(trust, prior, signature, notes):
    """Interpret an original BI journal that the caller has already authenticated to the approved image."""
    j = Reader(prior)
    p = trust.rules()
    require(j.take(8) == b"BIclaim1" and j.number(1) == 2 and j.number(1) == p.bits and j.take(32) == p.scope
            and j.take(32) == trust.raw_image and binary.Endpoint.parse(j) == binary.genesis(p),
            "unapproved original BI genesis or mapper")
    final = binary.Endpoint.parse(j)
    j.done()
    require(0 < final.index < p.stride, "unknown original source depth")
    size, actual = signed_link(trust.origin, signature, final.state, notes)
    return p, final, size, actual


def check_state(binding, state, opening):
    end, root = binding
    require(1 <= state.epoch <= end, "unlicensed historical cohort state")
    verify_inclusion(end, state.epoch - 1, seal_leaf(state.epoch, state), root, tuple(opening))


def run(case, target, mode):
    s, _, archive, native, prior, hist, job, claim = produce(case, target)
    d = AREA / (case + str(archive.states[-1].size))
    d.mkdir(exist_ok=True, parents=True)
    prefix = d / "cohort"
    (d / "cohort.job").write_bytes(job)
    (d / "cohort.expected").write_bytes(claim)
    env = {**os.environ, "RISC0_SERVER_PATH": str(SDK / "sdk/r0vm"), "RAYON_NUM_THREADS": "8"}
    env.pop("RISC0_DEV_MODE", None)
    artifact = AREA / "approved.bin"
    if mode == "execute":
        cmd = [HOST, mode, artifact, prefix.with_suffix(".job"), prefix.with_suffix(".executed"), native]
    elif mode == "prove":
        cmd = [HOST, mode, artifact, prefix.with_suffix(".job"), prefix.with_suffix(".receipt"), "succinct", native]
    else:
        cmd = [HOST, mode, (AREA / "approved.id").read_text().strip(), prefix.with_suffix(".receipt"),
               prefix.with_suffix(".verified")]
    result = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr + result.stdout)
    print(result.stdout.strip(), flush=True)
    if mode != "prove":
        checked = prefix.with_suffix(".executed" if mode == "execute" else ".verified").read_bytes()
        require(checked == claim, "stock guest reached a different cohort checkpoint")
        recovered, bound = bind(s.trust, s.images["ordinary"], prior, checked, s.signature, s.notes)
        origin = s.sources["ordinary"]
        require(recovered[0].scope == origin[0].scope and recovered[1:] == origin[1:],
                "stock derived checkpoint has a different signed origin")
        for state in archive.states[1:]:
            check_state(bound, state, inclusion_path(hist.at(hist.count), state.epoch - 1))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("build", "execute", "prove", "verify"))
    p.add_argument("--case", choices=("go", "sabre"), default="go")
    p.add_argument("--epoch", type=int, default=2)
    a = p.parse_args()
    if a.mode == "build":
        build()
    else:
        run(a.case, a.epoch, a.mode)
