# Incremental recursive commitment screen

This standalone Rust harness maintains the **commitment arithmetic** of a pinned RoKoko checkout after a native ring-cell replacement. It compares all cached digits and commitment outputs with fresh upstream recomputation. It implements no opening verifier, historical prefix proof, capacity transition, or transparency log. Its smaller matrix configurations have **no asserted security level**.

The ATS library does not depend on this harness or on RoKoko. The harness uses a separate manifest and lockfile because the upstream crate requires nightly Rust. The arithmetic backend is `incomplete-rexl`, written in Rust; the C++ Intel HEXL backend is disabled. Upstream `unsafe-sumcheck`, `crt-commitment`, `parallel`, `soft-norms`, and `calibration` features are also disabled. This harness does not exercise sumcheck or protocol norm verification.

From the ATS repository root, obtain the exact source revision without initializing its optional submodules:

```sh
git clone https://github.com/lattice-arguments/rokoko tmp/third-party/rokoko
git -C tmp/third-party/rokoko checkout --detach 58da08bdb4489d4ca57f00c90595c3d58484d052
rustup toolchain install nightly-2026-09-08 --profile minimal
env RUSTFLAGS='-C target-cpu=native' cargo +nightly-2026-09-08 build --locked --release --manifest-path benchmarks/rokoko-incremental/Cargo.toml
benchmarks/rokoko-incremental/target/release/ats-rokoko-incremental-screen 1024 64 128 example-seed
```

If the checkout already exists, inspect its revision and local changes before selecting the required commit. The build script rejects a different revision or changes to tracked upstream files. It never restores or modifies those files. A local path dependency avoids Cargo trying to fetch the unused C++ submodule over SSH.

Arguments are `HEIGHT WIDTH UPDATES SEED`; the reported experiment uses shapes `(64,4)`, `(256,16)`, and `(1024,64)`, 128 replacements, and three fresh processes per shape. Output is one JSON object containing every timing sample, initialization/setup costs, payload counts, and equality-check counts. The [recorded artifact](../rokoko-incremental-2026-09-09.json) includes the exact seeds, toolchain, feature selection, source/binary fingerprints, and process resource reports. The [research note](../../docs/ROKOKO_UPDATE_SCREEN.md) gives the algebra and complete scope.

The configuration's placement prefixes are dimension placeholders only. They are not a valid configuration for the upstream proof protocol. Successful equality checks show equivalence to its commitment computation for these inputs, not binding, knowledge soundness, or an end-to-end proof result.
