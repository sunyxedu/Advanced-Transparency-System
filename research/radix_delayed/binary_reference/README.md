# Preserved binary MMB comparator

`hash.rs`, `manager.rs` and `proof.rs` are byte-for-byte copies of the
SHA-384-capable materialized-history comparator used in the preceding local
research screen, before the delayed-radix experiment. Their SHA-256 values:

```
68c7d21283fd3a454c2461f24f89c7b17322309242dc669ed10a65473d951dbb  hash.rs
048698f12a85c4909c55b5285d74e91597ea941f4438cda583bf783a3ec986ab  manager.rs
aef3d583903cb3396aae68342a98cee51b470e979e345d8570ac82e3dad8006f  proof.rs
```

The topology and delayed scheduler follow
[Cevallos, Hambrock and Stewart's MMB](https://arxiv.org/abs/2511.13582).
This local reference implementation stores immutable nodes and all historical
bagging roots to support direct historical proofs. It is not the authors'
software and not their compact mountain-only archive. The latter storage
tradeoff remains a necessary separate comparison.

The benchmark uses SHA-384 for this comparator and all candidates. The old
binary verifier retains its one-bit closing programs, whereas the new mixed
arity verifier currently uses bytecodes. Both actual logical encodings are
charged; the benchmark does not pad the binary proofs to make them larger.
The new binary-flat profile is an implementation control, and does not
replace this earlier comparator.
