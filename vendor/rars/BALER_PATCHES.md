# Local patches

This is the Apache-2.0 `rars` 0.10.0 source release from crates.io
(<https://github.com/bitplane/rars>), vendored for one decoder fix and used through
`[patch.crates-io]` in the workspace manifest. Only `src/`, `COPYING`, `README.md` and the
manifest are copied (its tests and benchmarks are left out, and their `[[test]]`/`[[bench]]`
targets dropped from `Cargo.toml`). Everything else is unchanged.

## RAR 1.5 decoder reads past the end of its input (baler)

`src/codec/rar13.rs`: the RAR 1.3/1.5 (`Unpack15`) bit reader returns zero bits past the end
of the packed data, which the 16-bit look-ahead of the last codes needs. Nothing bounded
how far: a member whose header claims more output than its data holds decoded zeros until
the claim was met (fuzzing found a 1 KiB RAR 1.3 file claiming 4 GiB, a hang). The decode
loop now fails with `InvalidData("RAR 1.5 packed data ends before the unpacked size")` once
the codes consumed run more than 64 bits past the input (`ReaderBits::past_end`,
`PAST_END_SLACK_BITS`). The crate's own tests are not vendored (they need its fixtures);
baler's `crates/formats/rar/tests/rar.rs` checks the fix (`rars_fails_fast_past_the_packed_data`,
`moderately_lying_size_fails_at_the_end_of_the_data`). The RAR 2.0
and 2.9 bit readers already fail with `NeedMoreInput` there.

baler still refuses size claims over 16384x the packed size up front
(`crates/formats/rar/src/lib.rs`, `check_ratio`), as defence in depth.
