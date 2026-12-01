## What and why

<!-- What this changes, and the problem it solves. Link the issue if there is one. -->

## How it was tested

<!-- Tests added or run, platforms tried, archive formats checked. -->

- [ ] `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, and `cargo test --locked --workspace` pass
- [ ] `python3 scripts/check-no-c.py --locked` passes (no C/C++ build scripts introduced)
- [ ] `cargo run --locked -p baler-engine --example packaging -- --check` passes
- [ ] No private or copyrighted archives are committed as test fixtures
