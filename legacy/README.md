# Original implementation archive

`ATS_1.cpp` and `Gen.cpp` were moved here unchanged from commit `d87e3fb9a90981c367412ba201763a5f2687f57e`. They are retained for research provenance and do not participate in the Rust build.

The rewrite removes the original verification routines' dependence on server-side global arrays and root-recomputation functions. New verifiers explicitly receive a caller-pinned checkpoint and proof, and do not treat shared-state self-checks as remote verification.
