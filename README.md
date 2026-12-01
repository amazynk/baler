<div align="center">

<a href="https://amazynk.com/baler/"><img src=".github/assets/icon.png" alt="Baler" width="128" height="128"></a>

<h1>Baler</h1>

<p>
  A fast, safe archiver and command-line tool for 66 archive, compression and disk-image formats.
  <br>
  Free, open source and offline, on macOS, Windows and Linux.
</p>

<p>
  <a href="https://amazynk.com/baler/">Website</a>
  ·
  <a href="#features">Features</a>
  ·
  <a href="#formats">Formats</a>
  ·
  <a href="#safety">Safety</a>
  ·
  <a href="#download">Download</a>
  ·
  <a href="#usage">Usage</a>
  ·
  <a href="#documentation">Documentation</a>
  ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p>
  <a href="https://github.com/amazynk/baler/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/amazynk/baler/ci.yml?branch=main&style=flat-square&label=CI" alt="CI status"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-GPL--3.0-4358e0?style=flat-square" alt="License: GPL-3.0"></a>
  <a href="#formats"><img src="https://img.shields.io/badge/formats-85%20file%20types-d9961e?style=flat-square" alt="85 file types"></a>
  <a href="https://amazynk.com/discord/"><img src="https://img.shields.io/badge/chat-Discord-5865f2?style=flat-square" alt="Chat on Discord"></a>
</p>

</div>

<p align="center">
  <a href="https://amazynk.com/baler/#film"><img src=".github/assets/film.webp" alt="Watch the 52-second Baler launch film — browsing nested archives, live photo previews, smart compression and safe extraction" width="880"></a>
  <br>
  <sub>Watch <a href="https://amazynk.com/baler/#film">the 52-second launch film</a> on amazynk.com/baler, or see the silent <a href="docs/media/demo.mp4">70-second UI walkthrough</a>.</sub>
</p>

## About

Baler is a native desktop archiver and command-line tool built to open, browse, create, verify and
repair archives without getting in your way. Step into archives inside archives like regular
folders, preview images and text before unpacking a single byte, and put every core of your
machine to work when packing or extracting.

Every format reader and compression codec is written in safe Rust with zero C or C++ code. Safety
checks are on by default — blocking path escapes, zip bombs and symlink tricks, while preserving
macOS Gatekeeper and Windows SmartScreen download warnings. There is no account, no ads and no
telemetry. See [amazynk.com/baler](https://amazynk.com/baler/) for downloads and the interactive
format list.

## Features

<table>
<tr>
<td width="50%" valign="top">
<img src=".github/assets/screenshots/dark.webp" alt="Baler in dark mode browsing site-2019.tar.zst nested inside website-backup.zip with inline Markdown preview">
<h3>Browse nested archives, light or dark</h3>
Open archives inside archives at any depth without unpacking temporary folders. Preview photos,
Markdown, code and hex in the side pane (<kbd>F3</kbd>), search the whole archive with globs, and
check CRC-32, MD5, SHA-1, SHA-256 or BLAKE3 hashes in place.
</td>
<td width="50%" valign="top">
<img src=".github/assets/screenshots/create.webp" alt="Baler's New archive screen showing live size and time estimates across Fastest, Balanced, Opens anywhere and Smallest with AES-256 password and PAR2 recovery options">
<h3>Pick speed or size with real numbers</h3>
Before compressing, Baler samples your files to estimate final size and time across
<b>Fastest</b>, <b>Balanced</b>, <b>Opens anywhere</b> and <b>Smallest</b>. Add AES-256
encryption, split volumes, PAR2 recovery data or self-extracting output, and copy the matching
<code>baler</code> command in one click.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src=".github/assets/screenshots/disk.webp" alt="Baler browsing an APFS macOS disk image (old-mac.dmg) directly without mounting">
<h3>Open disk images without mounting</h3>
Inspect macOS <code>.dmg</code> (APFS and HFS+), <code>.iso</code> and UDF discs, Windows NTFS,
FAT, exFAT, WIM and MSI installers, Linux ext2–4 and SquashFS, and virtual machine disks
(<code>.vhd</code>, <code>.vhdx</code>, <code>.vmdk</code>, <code>.vdi</code>, <code>.qcow2</code>)
in the same read-only window.
</td>
<td width="50%" valign="top">
<img src=".github/assets/screenshots/formats.webp" alt="Baler's Supported file types modal listing 85 supported archive, compression, package and disk-image formats">
<h3>85 file types, all built in</h3>
From everyday <code>.zip</code>, <code>.7z</code>, <code>.rar</code> (1.3 through 7) and
<code>.tar.*</code> to packages, retro archives and game containers — compiled straight into one
binary with no codec packs or external tools to install.
</td>
</tr>
</table>

Also inside:

- **Smart Extract Here:** one top-level item lands beside the archive; multiple items go into a
  clean folder (`foo.tar.gz` → `foo/`, or `foo (2)/`) so an extraction never spills loose files or
  overwrites existing folders.
- **Edit in place:** open a file from an archive in its usual app; when you save it, Baler offers
  to write the change back — even inside nested archives.
- **Built-in repair and salvage:** save 5%, 10% or 20% PAR2 recovery files alongside important
  archives to repair damage later, or run `baler salvage` to recover every readable file from a
  broken zip or tar with no recovery data.
- **Progress you can trust:** live speed graph, steady time-left estimate, size saved so far, and
  a clear indicator if a job stalls.
- **System integration & sharing:** Finder Quick Actions on macOS, Windows Explorer menus, and
  Dolphin, Nautilus and Thunar actions on Linux, plus one-click handoff to [Zynk](https://zynk.it).
- **For everyone:** 6 paired light and dark themes, 10 languages (engine errors included), window
  zoom (`70%–200%`), keychain password storage, name-encoding picker for legacy archives, and full
  keyboard and screen-reader access ([docs/accessibility.md](docs/accessibility.md)).

## Formats

<table align="center">
<tr>
<td align="center"><b>17</b><br>Archives</td>
<td align="center"><b>17</b><br>Compression</td>
<td align="center"><b>16</b><br>Packages &amp; docs</td>
<td align="center"><b>20</b><br>Disks &amp; filesystems</td>
<td align="center"><b>15</b><br>Legacy &amp; games</td>
</tr>
</table>

- **Read &amp; write (15 formats):** `tar`, `zip`, `7z`, `gzip`, `zstd`, `xz`, `bzip2`, `lz4`,
  `lzip`, `lzma`, `compress`, `lzop`, `snappy`, `brotli` and `zlib`, plus split volumes, PAR2
  recovery sets and self-extracting archives.
- **Read-only (51 formats):** `RAR` (1.3–7), Apple Archive (`.aar`/`.yaa`), `ZPAQ`, `.deb`,
  `.rpm`, `.pkg`/`.xar`, `.msi`, `.cab`, `.chm`, `.wim`/`.esd`, NSIS installers, `.dmg`, `.iso`,
  `UDF`, `.vhd`/`.vhdx`, `.vmdk`, `.vdi`, `.qcow2`, `SquashFS`, `APFS`, `HFS+`, `NTFS`, `FAT`/
  `exFAT`, `ext2–4`, `StuffIt`, `LHA`, `ARJ`, `ACE`, `ALZ`, `EGG`, `ARC`, `ZOO`, Amiga `LZX`/
  `DMS`, `GRP`, `PAK`, `WAD` and Blizzard `MPQ`.

Any nested stack works (`.tar.gz.zst`, `.zip.gz`, a zip inside a tar inside a zip). See the full
capability table in [docs/formats.md](docs/formats.md) or browse interactively at
[amazynk.com/baler/#formats](https://amazynk.com/baler/#formats).

## Safety

- **Confined extraction:** paths are normalised and traversal (`..`), drive prefixes (`C:`) and
  UNC/device paths are rejected before touching disk. Symlinks and hard links must resolve inside
  the destination and are created only after all regular files are written.
- **Download warnings preserved:** files extracted from downloaded archives keep Windows
  Mark-of-the-Web (`Zone.Identifier`) and macOS quarantine (`com.apple.quarantine`) on files and
  folders so SmartScreen and Gatekeeper still protect you.
- **Bomb and evasion defence:** enforces output size (`--max-size`), nesting depth (`--max-depth`)
  and entry limits (`--max-entries`), rejects overlapping zip bombs and self-containing quines, and
  flags header discrepancies, hidden data and duplicate names with `baler t --strict`.
- **Atomic writes:** archives and in-place edits write to a temporary file first and rename into
  place only once complete.
- **Memory-safe and heavily fuzzed:** written in safe Rust with zero C/C++ code, cross-checked
  against 7-Zip and libarchive, and fuzzed across hundreds of millions of corrupted inputs
  ([docs/testing.md](docs/testing.md)).

## Download

Get the latest release from [Releases](https://github.com/amazynk/baler/releases/latest) or
[amazynk.com/baler](https://amazynk.com/baler/). One download includes both the desktop app and
the `baler` command-line tool.

| Platform | Packages | Runs on |
|---|---|---|
| **macOS** | `.dmg` (universal), CLI `.tar.gz` | Apple Silicon and Intel, macOS 11+ |
| **Windows** | Setup `.exe`, portable `.zip` | Windows 10 and 11, x64 |
| **Linux** | AppImage, `.deb`, `.rpm`, `.tar.gz`, Flatpak manifest | x86_64 and ARM64, glibc 2.35+, Wayland or X11 |

> [!NOTE]
> 0.1 builds are not code-signed yet, so macOS and Windows warn the first time you open them.
> **macOS:** open once, then System Settings → Privacy & Security → **Open Anyway**.
> **Windows:** on the SmartScreen prompt, choose **More info** → **Run anyway**.

### Build from source

Only [Rust](https://rustup.rs) is required — the pinned nightly toolchain in `rust-toolchain.toml`
installs automatically, with no CMake and no system `-dev` packages needed.

```sh
git clone https://github.com/amazynk/baler.git && cd baler
cargo build --release -p baler-cli                         # desktop app + CLI
cargo build --release -p baler-cli --no-default-features   # CLI only (fast build)
```

## Usage

```sh
baler --gui [ARCHIVE...]                 # open the desktop app
baler x project.tar.zst                  # extract neatly into ./project
baler x -r bundle.zip                    # unpack nested archives at any depth
baler c project.tar.zst project/         # format follows the file extension
baler c -p secret docs.7z docs/          # AES-256 (7z encrypts names too)
baler c --recovery 10% big.7z big/       # add PAR2 recovery files beside output
baler par repair big.7z.par2             # repair damaged archive slices
baler salvage broken.zip                 # recover readable files with no PAR2
baler t --strict download.zip            # verify checksums and flag evasion tricks
baler l --json bundle.zip                # structured JSON listing for scripts
baler convert old.rar new.tar.zst        # convert any readable archive to writable
baler mount big.7z /mnt/big              # read-only FUSE folder (Linux)
```

<details>
<summary><b>More CLI examples</b> (filters, pipes, split volumes, in-place edits, SFX)</summary>
<br>

```sh
# Filter entries with globs or stream directly to stdout
baler x site.zip -i '*.html' -x old
baler x logs.tar.gz -i app.log --stdout | grep ERROR
curl -sL "$URL" | baler x -

# Split volumes and self-extracting archives
baler c -v 700M big.7z big/              # big.7z.001, .002 ... (zip: .z01 ... .zip)
baler c --sfx setup.exe app/             # self-extracting 7z (needs baler-sfx)

# Edit archives (including nested ones) in place
baler add site.zip img/ --to assets
baler rm bundle.tar.zst --in site.zip old/

# List nested contents or inspect CPU features & format support
baler l -r -l bundle.zip
baler t -r bundle.zip
baler info
```

</details>

## Documentation

| Document | What's in it |
|---|---|
| [Formats](docs/formats.md) | Complete 66-format support matrix: codecs, encryption, split sets, recovery and disk images |
| [Architecture &amp; speed](docs/architecture.md) | Safe-Rust rules, parallel compression/decompression design and workspace crate layout |
| [Platform notes](docs/platform.md) | Tar xattrs/ACLs, macOS AppleDouble, Windows details, renderer fallback, settings and i18n |
| [Packaging](docs/packaging.md) | Installers, context menus, file associations, Windows `baler.com`/`baler.exe` and SFX stubs |
| [Testing &amp; fuzzing](docs/testing.md) | Differential tests against 7-Zip and libarchive, and what fuzzing found |
| [Benchmarks](docs/benchmarks.md) | Reproducible benchmark methodology and suite (`scripts/bench/`) |
| [Accessibility](docs/accessibility.md) | Keyboard navigation, focus order and screen-reader support |
| [Demo video](docs/demo.md) | Regenerating the 70-second tour (`docs/media/demo.mp4`) |

## Status

Baler 0.1 is the first public source release.

| | Status |
|---|---|
| ✅ Linux (x86_64, ARM64) | Full desktop app, CLI, FUSE mount and packaging |
| ✅ macOS (Apple Silicon, Intel) | Native menu bar, Finder Quick Actions, universal `.dmg` |
| ✅ Windows (x64) | Dual `baler.com`/`baler.exe`, Explorer menus, installer and portable `.zip` |
| 🚧 Packages | Unsigned on 0.1 |
| 🚧 Benchmarks | Suite is in `scripts/bench/`; quiet-machine comparisons coming soon |

Files that fail to open, or open differently from 7-Zip or libarchive, make the best
[bug reports](https://github.com/amazynk/baler/issues/new/choose).

## Contributing

Chat is on [Discord](https://amazynk.com/discord/), and bugs and format requests go to
[issues](https://github.com/amazynk/baler/issues/new/choose). Before opening a pull request, read
[CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Please report
security vulnerabilities privately as described in [SECURITY.md](SECURITY.md) (or email
[help@amazynk.com](mailto:help@amazynk.com)).

## License

Baler is licensed under the GNU General Public License v3.0 or later ([LICENSE](LICENSE)). The
desktop UI (`crates/gui`) uses [Slint](https://slint.dev) under its GPL-3.0-only option, so the
`baler` binary built with the default `gui` feature is distributed under GPL-3.0. Vendored crates
and third-party notices are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

<br>

<div align="center">
<sub>Made by the team behind <a href="https://zynk.it">Zynk</a> · <a href="https://amazynk.com">amazynk</a></sub>
</div>
