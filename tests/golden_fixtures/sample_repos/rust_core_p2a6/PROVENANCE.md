Historical fixture corpus: byte-identical copy of `crates/jev-core/{Cargo.toml,src/*.rs}` at tag
`v2.0-phase2a6-accepted` (commit 17dfd57e464db30fd52df3fd9c60435b4482fab9), the accepted state against which
the Phase 2A.6 exact parse/macro-count expectations (core macro parses = 94; paths.rs = 1 file + 4 macro parses)
and the v03 body-only mutation target (`let s = val?.trim();` in session.rs) were established.
Frozen so exact-count obligations do not drift with the evolving production `crates/jev-core` source.
GRAPH-RC-01.
