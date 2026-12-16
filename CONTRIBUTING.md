# Contributing

Thanks for helping. Bug reports, ideas and pull requests are welcome. Chat is on
[Discord](https://amazynk.com/discord/?source=baler), bugs go to
[issues](https://github.com/amazynk/baler/issues/new/choose), and security problems go
privately, as [SECURITY.md](SECURITY.md) describes. For anything large, start with an issue
or a message on Discord so we can agree on the approach first. Everyone taking part is
expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

## Ground rules

- **Safe Rust only.** Every workspace crate forbids `unsafe_code` (the
  Slint-generated UI bindings deny it instead, since Slint's generated code opts out locally).
  No C or C++ build scripts are allowed; `python3 scripts/check-no-c.py --locked` enforces
  this in CI.
- **Safety by default.** Any format or extraction change must preserve Baler's path
  normalisation, link confinement, bomb limits, and quarantine / Mark-of-the-Web handling.
- **Offline and local.** No telemetry and no unprompted network access.
- **Small, focused changes with tests.** Parser and codec bug fixes must include a regression
  test. If you add or change file types in `crates/engine/src/platform/filetypes.rs`,
  regenerate the desktop-integration files with
  `cargo run -p baler-engine --example packaging`.
- Never commit copyrighted or private archives as test fixtures; build synthetic fixtures in
  code or use clearly licensed public samples.

## Before you open a pull request

```sh
cargo fmt --all --check
python3 scripts/check-no-c.py --locked --verbose
cargo run --locked -p baler-engine --example packaging -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

For GUI string changes, update the translation catalogues with `python3 scripts/i18n.py merge`
and check coverage with `python3 scripts/i18n.py check`.

## License

Contributions to Baler are licensed under the GNU General Public License v3.0 or later
(`GPL-3.0-or-later`), matching [LICENSE](LICENSE).
