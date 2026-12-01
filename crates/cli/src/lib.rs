//! `baler`: the command-line interface, and the entry point that picks between it and the
//! desktop GUI (`baler --gui`, crate `baler-gui`). See [`main`].

mod edit;
mod json;
mod par;

use std::{
    ffi::OsString,
    io::{IsTerminal, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use baler_core::{EntryKind, Format, Level, Progress};
use baler_cpu::Features;
use baler_engine::{
    Charset, CreateOptions, Destination, Engine, ExtractOptions, Listed, MarkOfTheWeb, MetaOptions,
    Nested, Overwrite, Selection, UnsafeEntry,
};
use clap::{Args, Parser, Subcommand};
use indicatif::{HumanBytes, HumanDuration, ProgressBar, ProgressStyle};

#[derive(Parser)]
#[command(
    name = "baler",
    version,
    about = "Fast, safe archiving for every format"
)]
#[cfg_attr(feature = "gui", command(after_help = GUI_HINT))]
struct Cli {
    /// Worker threads (default: all cores).
    #[arg(short = 'j', long, global = true)]
    threads: Option<NonZeroUsize>,
    /// No progress bars or summaries.
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Extract archives (into a fresh folder next to the archive unless -o is given).
    #[command(visible_alias = "x")]
    Extract(ExtractArgs),
    /// Create an archive; the format follows the extension (.tar.zst, .zip, .tgz, .gz ...).
    #[command(visible_alias = "c")]
    Create(CreateArgs),
    /// List contents.
    #[command(visible_alias = "l", visible_alias = "ls")]
    List(ListArgs),
    /// Verify integrity by decoding everything.
    #[command(visible_alias = "t")]
    Test(TestArgs),
    /// Add files and directories to an existing archive.
    Add(edit::AddArgs),
    /// Remove entries (directories with their contents) from an archive.
    #[command(visible_alias = "remove", visible_alias = "delete")]
    Rm(edit::RmArgs),
    /// Rename or move an entry or directory inside an archive.
    #[command(visible_alias = "move", visible_alias = "rename")]
    Mv(edit::MvArgs),
    /// Create empty directories inside an archive.
    Mkdir(edit::MkdirArgs),
    /// Show the archive comment, or set it (zip): `baler comment a.zip "text"`, `-` reads
    /// standard input, `--remove` deletes it.
    Comment(edit::CommentArgs),
    /// Convert an archive to another format (tar to tar streams without recompressing twice).
    Convert(edit::ConvertArgs),
    /// PAR2 recovery data: `par create`, `par verify`, `par repair`.
    Par(par::ParArgs),
    /// Extract what can still be read from a damaged zip or (compressed) tar archive,
    /// without recovery data; reports each entry that is lost and why.
    Salvage(SalvageArgs),
    /// Mount an archive read-only as a directory (FUSE): any format baler reads. Press
    /// Enter to unmount (or run `fusermount3 -u DIR`).
    #[cfg(target_os = "linux")]
    Mount(MountArgs),
    /// Show build, CPU and format support.
    Info,
}

#[cfg(target_os = "linux")]
#[derive(Args)]
struct MountArgs {
    /// The archive.
    archive: PathBuf,
    /// An existing, empty directory to mount it on.
    mountpoint: PathBuf,
    /// Password for encrypted archives.
    #[arg(long, env = "BALER_PASSWORD", hide_env_values = true)]
    password: Option<String>,
}

#[derive(Args)]
struct SalvageArgs {
    /// The damaged archive.
    archive: PathBuf,
    /// Extract into exactly this directory (default: a fresh folder next to the archive).
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)] // one per CLI flag
struct ExtractArgs {
    /// Archives to extract; `-` reads one from standard input.
    #[arg(required = true)]
    archives: Vec<PathBuf>,
    /// Extract into exactly this directory.
    #[arg(short, long, conflicts_with = "here")]
    output: Option<PathBuf>,
    #[command(flatten)]
    filter: FilterArgs,
    /// Write the files' contents to standard output, one after another in archive order,
    /// instead of extracting them (like `unzip -p`, `tar -O`).
    #[arg(long, conflicts_with_all = ["output", "here"])]
    stdout: bool,
    /// Extract next to each archive instead of into the current directory (still never
    /// spilling loose files: several top-level items get a folder named after the archive).
    #[arg(long)]
    here: bool,
    #[command(flatten)]
    nested: NestedArgs,
    #[command(flatten)]
    names: NamesArgs,
    /// Replace existing files.
    #[arg(long, conflicts_with = "skip_existing")]
    overwrite: bool,
    /// Keep existing files.
    #[arg(long)]
    skip_existing: bool,
    /// Do not restore permissions.
    #[arg(long)]
    no_permissions: bool,
    /// Do not restore modification times.
    #[arg(long)]
    no_times: bool,
    /// Restore setuid, setgid and sticky bits (stripped by default).
    #[arg(long)]
    preserve_special: bool,
    /// Restore owners and groups (only when running as root).
    #[arg(long)]
    same_owner: bool,
    /// Do not restore extended attributes stored in the archive.
    #[arg(long, overrides_with = "xattrs")]
    no_xattrs: bool,
    /// Restore extended attributes stored in the archive (the default).
    #[arg(long, hide = true)]
    xattrs: bool,
    /// Restore POSIX ACLs stored in the archive.
    #[arg(long)]
    acls: bool,
    /// Write runs of zeros as holes in every file (entries stored sparse always are).
    #[arg(long)]
    sparse: bool,
    /// Extract `AppleDouble` `._name` files (in `__MACOSX/` in zips from a Mac, beside each
    /// file in tars from a Mac) as plain files. By default they become the extended
    /// attributes of the files they belong to on macOS, and are left out elsewhere.
    #[arg(long)]
    keep_apple_double: bool,
    /// Give extracted files the downloaded archive's mark, so they stay marked: Windows'
    /// Mark-of-the-Web (`Zone.Identifier`) on all files, only risky ones, or none; macOS's
    /// quarantine on every file and folder (`risky` too), or none.
    #[arg(long, value_enum, default_value = "all")]
    mark_of_the_web: MotwArg,
    /// Abort if output exceeds this size (e.g. 10G); guards against bombs.
    #[arg(long, value_parser = parse_size)]
    max_size: Option<u64>,
    /// MPQ patch archives: the archives they patch, oldest first (repeat the option for a
    /// chain); patch files are then applied, their MD5s checked. Without it, the chain
    /// beside the archive is used if the games' naming (`wow-update-base-NNNNN.MPQ`,
    /// `patch-N.MPQ`, ...) and the patches' MD5s settle it; a warning names it.
    #[arg(long = "mpq-base", value_name = "MPQ")]
    mpq_base: Vec<PathBuf>,
    /// Password for encrypted entries (or set `BALER_PASSWORD`).
    #[arg(long, env = "BALER_PASSWORD", hide_env_values = true)]
    password: Option<String>,
}

#[derive(Args)]
struct CreateArgs {
    output: PathBuf,
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    /// fastest | default | best | a number.
    #[arg(short, long, default_value = "default", value_parser = parse_level)]
    level: Level,
    /// Layer stack overriding the extension, e.g. `tar.zst`.
    #[arg(short = 'F', long)]
    format: Option<String>,
    /// Replace an existing output file.
    #[arg(short, long)]
    force: bool,
    /// Encrypt with this password (AES-256): a zip's file contents (names stay readable),
    /// or a 7z's contents and names. Not taken from `BALER_PASSWORD`, so creating never
    /// encrypts by surprise.
    #[arg(short, long)]
    password: Option<String>,
    /// Split into volumes of this size (e.g. 700M, 4G): `out.7z.001`, `out.7z.002` ...,
    /// which 7-Zip and baler open from any volume; a zip splits as `zip -s` does,
    /// `out.z01`, `out.z02` ... `out.zip`.
    #[arg(short, long, value_parser = parse_size)]
    volume_size: Option<u64>,
    /// Also write PAR2 recovery data: a percentage (`10%`) or a number of recovery slices;
    /// `OUT.par2` and `OUT.vol000+NN.par2` next to the archive.
    #[arg(long, value_parser = par::parse_redundancy)]
    recovery: Option<baler_engine::Redundancy>,
    /// Make a self-extracting executable (a 7z inside unless --format zip), e.g.
    /// `baler c --sfx out.exe files`. Needs the extractor stub installed next to baler.
    #[arg(long)]
    sfx: bool,
    /// The extractor stub for --sfx (e.g. one built for another platform).
    #[arg(long, requires = "sfx")]
    sfx_stub: Option<PathBuf>,
    #[command(flatten)]
    meta: CreateMetaArgs,
    /// Zip and 7z: also store extended attributes and resource forks as `AppleDouble`
    /// `__MACOSX/._name` files, the way macOS Archive Utility does.
    #[arg(long)]
    apple_double: bool,
}

/// What tar archives record beyond names, modes and times (also `baler add`).
#[derive(Args, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // one per CLI flag
pub(crate) struct CreateMetaArgs {
    /// Store extended attributes (tar only).
    #[arg(long, overrides_with = "no_xattrs")]
    xattrs: bool,
    #[arg(long, hide = true)]
    no_xattrs: bool,
    /// Store POSIX ACLs (tar only).
    #[arg(long)]
    acls: bool,
    /// Store holes in sparse files as runs of zeros (by default they stay holes; tar only).
    #[arg(long)]
    no_sparse: bool,
    /// Do not record owner and group ids (tar only).
    #[arg(long)]
    no_owner: bool,
}

impl From<CreateMetaArgs> for MetaOptions {
    fn from(a: CreateMetaArgs) -> Self {
        Self {
            xattrs: a.xattrs && !a.no_xattrs,
            acls: a.acls,
            sparse: !a.no_sparse,
            owner: !a.no_owner,
            apple_double: false,
        }
    }
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum MotwArg {
    All,
    Risky,
    Off,
}

impl From<MotwArg> for MarkOfTheWeb {
    fn from(a: MotwArg) -> Self {
        match a {
            MotwArg::All => Self::All,
            MotwArg::Risky => Self::Risky,
            MotwArg::Off => Self::Off,
        }
    }
}

#[derive(Args)]
struct ListArgs {
    /// The archive; `-` reads it from standard input.
    archive: PathBuf,
    #[command(flatten)]
    filter: FilterArgs,
    /// One JSON object per line: path, kind, size, mtime (Unix seconds), link target,
    /// nested archive layers, or why an entry would not be extracted.
    #[arg(long, conflicts_with = "long")]
    json: bool,
    #[command(flatten)]
    nested: NestedArgs,
    #[command(flatten)]
    names: NamesArgs,
    /// Show kind and size.
    #[arg(short, long)]
    long: bool,
    /// Also list Mac metadata: `__MACOSX/` and the `._name` file beside an entry called
    /// `name`. Extraction turns these into their files' attributes on macOS and leaves
    /// them out elsewhere (see `extract --keep-apple-double`), so the listing does too.
    #[arg(short, long)]
    all: bool,
    /// MPQ patch archives: the archives they patch, oldest first (repeat the option for a
    /// chain); patch files are then applied, their MD5s checked. Without it, the chain
    /// beside the archive is used if the games' naming (`wow-update-base-NNNNN.MPQ`,
    /// `patch-N.MPQ`, ...) and the patches' MD5s settle it; a warning names it.
    #[arg(long = "mpq-base", value_name = "MPQ")]
    mpq_base: Vec<PathBuf>,
    #[arg(long, env = "BALER_PASSWORD", hide_env_values = true)]
    password: Option<String>,
}

#[derive(Args)]
struct TestArgs {
    #[arg(required = true)]
    archives: Vec<PathBuf>,
    /// Also report structural anomalies that make tools disagree about an archive's
    /// contents (zip: headers that disagree, hidden or overlapping entries, data before or
    /// after the archive, concatenated archives; any format: names stored twice or
    /// differing only in case), and fail if there are any.
    #[arg(long)]
    strict: bool,
    #[command(flatten)]
    nested: NestedArgs,
    #[command(flatten)]
    names: NamesArgs,
    /// MPQ patch archives: the archives they patch, oldest first (repeat the option for a
    /// chain); patch files are then applied, their MD5s checked. Without it, the chain
    /// beside the archive is used if the games' naming (`wow-update-base-NNNNN.MPQ`,
    /// `patch-N.MPQ`, ...) and the patches' MD5s settle it; a warning names it.
    #[arg(long = "mpq-base", value_name = "MPQ")]
    mpq_base: Vec<PathBuf>,
    #[arg(long, env = "BALER_PASSWORD", hide_env_values = true)]
    password: Option<String>,
}

#[derive(Args, Clone, Copy)]
pub(crate) struct NamesArgs {
    /// Charset of names stored without one (zip without the UTF-8 flag, RAR 1.x-4, LHA, ARJ,
    /// tar), instead of detecting it per archive: cp437, cp850, cp866, cp1252, sjis,
    /// gbk, big5, euc-kr, utf-8 ...
    #[arg(short = 'e', long = "name-encoding", value_name = "CHARSET", value_parser = parse_charset)]
    pub(crate) charset: Option<Charset>,
}

pub(crate) fn parse_charset(s: &str) -> Result<Charset, String> {
    Charset::from_label(s).ok_or_else(|| {
        let known: Vec<&str> = Charset::common().iter().map(|c| c.name()).collect();
        format!("unknown charset `{s}`; try one of {}", known.join(", "))
    })
}

/// Which entries an operation takes.
#[derive(Args, Clone)]
struct FilterArgs {
    /// Only entries matching PATTERN (repeatable): a glob (`*.txt`, `docs/*`, `IMG_00?.jpg`,
    /// case-insensitive) or an exact name; it matches the file name, or the whole path when
    /// it has a `/`. A matching folder brings everything in it.
    #[arg(short = 'i', long = "include", value_name = "PATTERN")]
    include: Vec<String>,
    /// Leave out entries matching PATTERN (repeatable; as --include, and wins over it).
    #[arg(short = 'x', long = "exclude", value_name = "PATTERN")]
    exclude: Vec<String>,
}

impl FilterArgs {
    fn selection(&self) -> Option<Selection> {
        (!self.include.is_empty() || !self.exclude.is_empty())
            .then(|| Selection::matching(&self.include, &self.exclude))
    }
}

/// An archive given as `-` is read from standard input into a temporary file named
/// `stdin` (archives need random access); other paths are used as they are.
struct Input {
    path: PathBuf,
    _spool: Option<tempfile::TempDir>,
}

impl Input {
    fn new(path: &Path) -> Result<Self> {
        if path != Path::new("-") {
            return Ok(Self {
                path: path.to_owned(),
                _spool: None,
            });
        }
        let dir = tempfile::Builder::new().prefix("baler-stdin").tempdir()?;
        let file = dir.path().join("stdin");
        let mut out = std::fs::File::create(&file)?;
        std::io::copy(&mut std::io::stdin().lock(), &mut out)
            .context("reading the archive from standard input")?;
        Ok(Self {
            path: file,
            _spool: Some(dir),
        })
    }
}

#[derive(Args, Clone, Copy)]
struct NestedArgs {
    /// Also open archives inside archives, at any depth.
    #[arg(short, long)]
    recursive: bool,
    /// Nesting limit for --recursive.
    #[arg(long, default_value_t = Nested::default().max_depth)]
    max_depth: usize,
    /// Limit for --recursive on the entries inside nested archives, all levels together
    /// (guards against fan-out archive bombs).
    #[arg(long, default_value_t = Nested::MAX_ENTRIES)]
    max_entries: u64,
}

impl From<NestedArgs> for Nested {
    fn from(a: NestedArgs) -> Self {
        Self {
            recurse: a.recursive,
            max_depth: a.max_depth,
            max_entries: a.max_entries,
        }
    }
}

/// Shown under the help, so a bare `baler` in a terminal points at the GUI too.
#[cfg(feature = "gui")]
const GUI_HINT: &str = "Graphical interface: `baler --gui` opens the desktop app, \
`baler --gui ARCHIVE...` opens archives in it. `--gui` or `--cli` as the first argument \
picks the interface; started without arguments outside a terminal (double-clicked, from a \
launcher), baler opens the GUI.";

/// Which interface the binary runs when its arguments don't choose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// The `baler` binary: the command line, except that without arguments and outside a
    /// terminal (double-clicked, a desktop launcher, Finder) it opens the GUI.
    Auto,
    /// The windowed Windows build (`baler.exe` beside the console `baler.com`): the GUI
    /// unless `--cli` comes first.
    Gui,
}

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Cli,
    Gui,
}

/// The interface for `args` (without the program name), and how many leading arguments
/// chose it (`--gui`/`--cli`, which only count first).
fn choose(start: Start, args: &[OsString], terminal: bool, display: bool) -> (Mode, usize) {
    match args.first().and_then(|a| a.to_str()) {
        Some("--gui") => return (Mode::Gui, 1),
        Some("--cli") => return (Mode::Cli, 1),
        _ => {}
    }
    let gui = match start {
        Start::Gui => true,
        Start::Auto => args.is_empty() && !terminal && display,
    };
    if gui && cfg!(feature = "gui") {
        (Mode::Gui, 0)
    } else {
        (Mode::Cli, 0)
    }
}

/// Whether any of the standard streams is a terminal: someone typed the command.
fn started_from_terminal() -> bool {
    std::io::stdin().is_terminal()
        || std::io::stdout().is_terminal()
        || std::io::stderr().is_terminal()
}

/// Whether a window could be shown: on X11/Wayland systems a display must be named, so a
/// bare `baler` from cron or over plain SSH prints help rather than failing to open one.
fn display_available() -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        return true;
    }
    ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|s| !s.is_empty()))
}

/// Whether the GUI arguments `args` open a window (`--screenshot` renders offscreen, the
/// help only prints).
fn needs_window(args: &[OsString]) -> bool {
    !matches!(
        args.first().and_then(|a| a.to_str()),
        Some("--screenshot" | "-h" | "--help")
    )
}

/// The entry point of both binaries: runs the GUI or the command line, as the arguments,
/// `start` and the way baler was started decide (see [`Start`]).
pub fn main(start: Start) -> ExitCode {
    let mut args = std::env::args_os();
    let program = args.next().unwrap_or_else(|| "baler".into());
    let args: Vec<OsString> = args.collect();
    let (mode, skip) = choose(start, &args, started_from_terminal(), display_available());
    let rest: Vec<OsString> = args.into_iter().skip(skip).collect();
    match mode {
        Mode::Gui if needs_window(&rest) && !display_available() => {
            eprintln!(
                "baler: no display to open the GUI on (neither DISPLAY nor WAYLAND_DISPLAY \
                 is set); the command line works without one, see `baler --help`"
            );
            ExitCode::FAILURE
        }
        Mode::Gui => gui(rest.into_iter()),
        Mode::Cli => cli(Cli::parse_from(std::iter::once(program).chain(rest))),
    }
}

#[cfg(feature = "gui")]
fn gui(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Result<Vec<String>, _> = args.map(OsString::into_string).collect();
    match args {
        Ok(args) => baler_gui::main_with(args),
        Err(bad) => {
            eprintln!(
                "baler: argument is not valid Unicode: {}",
                bad.to_string_lossy()
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(feature = "gui"))]
fn gui(_: impl Iterator<Item = OsString>) -> ExitCode {
    eprintln!("baler: this build has no GUI (built without the `gui` feature); see `baler --help`");
    ExitCode::FAILURE
}

fn cli(cli: Cli) -> ExitCode {
    let exists_hint = match cli.command {
        Command::Create(_) | Command::Convert(_) => Some("use -f/--force to replace it"),
        Command::Extract(_) | Command::Add(_) => Some("use --overwrite or --skip-existing"),
        _ => None,
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("baler: {e:#}");
            let found = e
                .chain()
                .find_map(|c| c.downcast_ref::<baler_core::Error>());
            // It may have travelled inside an `io::Error`.
            let found = match found {
                Some(baler_core::Error::Io(io)) => io
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<baler_core::Error>())
                    .or(found),
                other => other,
            };
            match found {
                Some(baler_core::Error::PasswordRequired { .. }) => {
                    eprintln!("baler: give it with --password (or set BALER_PASSWORD)");
                }
                Some(baler_core::Error::WrongPassword { .. }) => {
                    eprintln!("baler: check the password given with --password or BALER_PASSWORD");
                }
                Some(baler_core::Error::Exists(_)) => {
                    if let Some(hint) = exists_hint {
                        eprintln!("baler: {hint}");
                    }
                }
                _ => {}
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let mut engine = Engine::default();
    if let Some(threads) = cli.threads {
        engine.threads = threads;
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads.get())
            .build_global()
            .context("starting thread pool")?;
    }
    // Otherwise rayon starts its pool (one thread per core, as the engine assumes) on first
    // use, so small jobs that never need it do not pay for it.
    match cli.command {
        Command::Extract(a) => extract(engine, cli.quiet, a),
        Command::Create(a) => create(&engine, cli.quiet, a),
        Command::List(a) => list(engine, cli.quiet, a),
        Command::Test(a) => test(engine, cli.quiet, a),
        Command::Add(a) => edit::add(engine, cli.quiet, a),
        Command::Rm(a) => edit::rm(engine, cli.quiet, a),
        Command::Mv(a) => edit::mv(engine, cli.quiet, a),
        Command::Mkdir(a) => edit::mkdir(engine, cli.quiet, a),
        Command::Comment(a) => edit::comment(engine, cli.quiet, a),
        Command::Convert(a) => edit::convert(engine, cli.quiet, a),
        Command::Par(a) => par::par(&engine, cli.quiet, a),
        Command::Salvage(a) => salvage(&engine, cli.quiet, &a),
        #[cfg(target_os = "linux")]
        Command::Mount(a) => mount(engine, cli.quiet, a),
        Command::Info => {
            info(&engine);
            Ok(())
        }
    }
}

fn password(p: Option<String>) -> Option<Arc<[u8]>> {
    p.map(|p| Arc::from(p.into_bytes()))
}

fn extract(mut engine: Engine, quiet: bool, a: ExtractArgs) -> Result<()> {
    engine.mpq_bases.clone_from(&a.mpq_base);
    engine.nested = a.nested.into();
    engine.name_charset = a.names.charset;
    engine.password = password(a.password);
    let opts = ExtractOptions {
        overwrite: if a.overwrite {
            Overwrite::Replace
        } else if a.skip_existing {
            Overwrite::Skip
        } else {
            Overwrite::Error
        },
        permissions: !a.no_permissions,
        times: !a.no_times,
        max_bytes: a.max_size,
        special_bits: a.preserve_special,
        owner: a.same_owner,
        xattrs: !a.no_xattrs,
        acls: a.acls,
        sparse: a.sparse,
        mark_of_the_web: a.mark_of_the_web.into(),
        keep_apple_double: a.keep_apple_double,
    };
    let select = a.filter.selection();
    if a.archives.iter().filter(|p| *p == Path::new("-")).count() > 1 {
        bail!("standard input (`-`) can be read only once");
    }
    let mut refused = 0;
    for given in &a.archives {
        let input = Input::new(given)?;
        let archive = &input.path;
        if a.stdout {
            let mut out = std::io::BufWriter::with_capacity(1 << 16, std::io::stdout());
            let (_, warnings) = engine
                .cat(archive, select.as_ref(), &mut out)
                .with_context(|| format!("reading `{}`", given.display()))?;
            warn_all(&warnings);
            continue;
        }
        let dest = match &a.output {
            Some(dir) => Destination::Into(dir.clone()),
            None if a.here => Destination::Smart(archive_dir(archive)),
            None => Destination::Smart(std::env::current_dir()?),
        };
        let bar = Bar::new(quiet, &given.display().to_string());
        let started = Instant::now();
        let done = engine
            .extract_selected(
                archive,
                &dest,
                opts,
                select.as_ref(),
                &(bar.clone() as Arc<dyn Progress>),
            )
            .with_context(|| format!("extracting `{}`", given.display()))?;
        bar.finish();
        let r = &done.report;
        warn_all(&r.warnings);
        refused += done.refused.len();
        if !quiet {
            eprintln!(
                "{} -> {}  [{}]  {} files, {} dirs, {} links, {}{}",
                given.display(),
                done.path.display(),
                layer_names(&done.layers),
                r.files,
                r.dirs,
                r.links,
                HumanBytes(r.bytes),
                rate(r.bytes, started.elapsed()),
            );
        }
    }
    unsafe_skipped(refused)
}

#[cfg(target_os = "linux")]
fn mount(mut engine: Engine, quiet: bool, a: MountArgs) -> Result<()> {
    use std::io::IsTerminal;
    engine.password = password(a.password);
    let interactive = std::io::stdin().is_terminal();
    if !quiet {
        eprintln!(
            "mounting `{}` on `{}` (read-only); {}",
            a.archive.display(),
            a.mountpoint.display(),
            if interactive {
                "press Enter to unmount".to_owned()
            } else {
                format!("unmount with `fusermount3 -u {}`", a.mountpoint.display())
            }
        );
    }
    baler_mount::mount(&engine, &a.archive, &a.mountpoint, interactive)
        .with_context(|| format!("mounting `{}`", a.archive.display()))
}

fn salvage(engine: &Engine, quiet: bool, a: &SalvageArgs) -> Result<()> {
    let dest = match &a.output {
        Some(dir) => Destination::Into(dir.clone()),
        None => Destination::Smart(archive_dir(&a.archive)),
    };
    let bar = Bar::new(quiet, &a.archive.display().to_string());
    let done = engine
        .salvage(
            &a.archive,
            &dest,
            ExtractOptions::default(),
            &(bar.clone() as Arc<dyn Progress>),
        )
        .with_context(|| format!("salvaging `{}`", a.archive.display()))?;
    bar.finish();
    warn_all(&done.extracted.report.warnings);
    for line in &done.lost {
        eprintln!("lost: {line}");
    }
    if !quiet {
        eprintln!(
            "{} -> {}  [{}]  {} entries recovered",
            a.archive.display(),
            done.extracted.path.display(),
            layer_names(&done.extracted.layers),
            done.recovered,
        );
    }
    unsafe_skipped(done.extracted.refused.len())?;
    match done.lost.len() {
        0 => Ok(()),
        n => bail!("{n} part(s) of the archive could not be recovered (listed above)"),
    }
}

/// Fails, after everything else was done, when entries were skipped as unsafe.
fn unsafe_skipped(count: usize) -> Result<()> {
    match count {
        0 => Ok(()),
        1 => bail!("skipped 1 entry with an unsafe name or link"),
        n => bail!("skipped {n} entries with unsafe names or links"),
    }
}

fn create(engine: &Engine, quiet: bool, a: CreateArgs) -> Result<()> {
    let layers = a.format.map(|f| Format::from_file_name(&format!("x.{f}")));
    if layers.as_ref().is_some_and(Vec::is_empty) {
        bail!("unknown --format");
    }
    let opts = CreateOptions {
        level: a.level,
        layers,
        overwrite: a.force,
        password: password(a.password),
        volume_size: a.volume_size,
        meta: MetaOptions {
            apple_double: a.apple_double,
            ..a.meta.into()
        },
        recovery: a.recovery,
        sfx: a
            .sfx
            .then_some(baler_engine::SfxOptions { stub: a.sfx_stub }),
    };
    let bar = Bar::new(quiet, &a.output.display().to_string());
    let started = Instant::now();
    let done = engine
        .create(&a.output, &a.inputs, &opts, &*bar)
        .with_context(|| format!("creating `{}`", a.output.display()))?;
    bar.finish();
    warn_all(&done.warnings);
    if !quiet {
        let ratio = if done.bytes_in == 0 {
            0.0
        } else {
            done.bytes_out as f64 / done.bytes_in as f64 * 100.0
        };
        let volumes = if done.volumes > 1 {
            format!(" in {} volumes", done.volumes)
        } else {
            String::new()
        };
        eprintln!(
            "{}{volumes}  [{}]  {} entries, {} -> {} ({ratio:.1}%){}",
            done.path.display(),
            layer_names(&done.layers),
            done.entries,
            HumanBytes(done.bytes_in),
            HumanBytes(done.bytes_out),
            rate(done.bytes_in, started.elapsed()),
        );
        if let Some(recovery) = &done.recovery {
            par::print_created(recovery);
        }
    }
    Ok(())
}

fn list(mut engine: Engine, quiet: bool, a: ListArgs) -> Result<()> {
    engine.mpq_bases.clone_from(&a.mpq_base);
    engine.nested = a.nested.into();
    engine.name_charset = a.names.charset;
    engine.password = password(a.password);
    engine.mac_metadata = a.all;
    let input = Input::new(&a.archive)?;
    let select = a.filter.selection();
    let out = Mutex::new(std::io::BufWriter::new(std::io::stdout()));
    let totals = Mutex::new((0u64, 0u64));
    let refused = Mutex::new(Vec::new());
    let listing = engine
        .list_all(
            &input.path,
            &|item| {
                if select
                    .as_ref()
                    .is_some_and(|s| !s.contains(&item.entry.path))
                {
                    return;
                }
                let line = if a.json {
                    json::listed(&item)
                } else {
                    list_line(&item, a.long)
                };
                let _ = writeln!(out.lock().expect("poisoned"), "{line}");
                if item.entry.is_file() && item.nested.is_none() {
                    let mut t = totals.lock().expect("poisoned");
                    t.0 += 1;
                    t.1 += item.entry.size;
                }
            },
            Some(&|entry: UnsafeEntry| {
                let line = if a.json {
                    json::refused(&entry)
                } else {
                    refused_line(&entry, a.long)
                };
                let _ = writeln!(out.lock().expect("poisoned"), "{line}");
                refused.lock().expect("poisoned").push(entry);
            }),
        )
        .with_context(|| format!("listing `{}`", a.archive.display()))?;
    out.into_inner().expect("poisoned").flush()?;
    warn_all(&listing.warnings);
    let refused = refused.into_inner().expect("poisoned");
    for entry in &refused {
        eprintln!(
            "warning: `{}` would not be extracted: {}",
            entry.name, entry.reason
        );
    }
    if !quiet {
        let (files, bytes) = *totals.lock().expect("poisoned");
        eprintln!(
            "[{}]  {files} files, {}",
            layer_names(&listing.layers),
            HumanBytes(bytes)
        );
        match listing.mac_metadata {
            0 => {}
            1 => eprintln!("1 Mac metadata file not listed (--all lists it)"),
            n => eprintln!("{n} Mac metadata files not listed (--all lists them)"),
        }
    }
    unsafe_skipped(refused.len())
}

/// A listing line for an entry extraction refuses, marked `!`.
fn refused_line(entry: &UnsafeEntry, long: bool) -> String {
    if long {
        format!("! {:>12}  {}  [unsafe: {}]", "-", entry.name, entry.reason)
    } else {
        format!("{}  [unsafe: {}]", entry.name, entry.reason)
    }
}

fn list_line(item: &Listed, long: bool) -> String {
    let e = &item.entry;
    let shown = match (&e.kind, &item.nested) {
        (_, Some(l)) => format!("{}/  [{}]", e.path, layer_names(l)),
        (EntryKind::Dir, _) => format!("{}/", e.path),
        (EntryKind::Symlink(t), _) => format!("{} -> {t}", e.path),
        (EntryKind::Hardlink(t), _) => format!("{} => {t}", e.path),
        _ => e.path.to_string(),
    };
    if !long {
        return shown;
    }
    let kind = match e.kind {
        EntryKind::File if item.nested.is_some() => 'a',
        EntryKind::File => '-',
        EntryKind::Dir => 'd',
        EntryKind::Symlink(_) => 'l',
        EntryKind::Hardlink(_) => 'h',
        EntryKind::Special => 's',
    };
    if item.size_known {
        format!("{kind} {:>12}  {shown}", e.size)
    } else {
        format!("{kind} {:>12}  {shown}", "-")
    }
}

fn test(mut engine: Engine, quiet: bool, a: TestArgs) -> Result<()> {
    engine.mpq_bases.clone_from(&a.mpq_base);
    engine.nested = a.nested.into();
    engine.name_charset = a.names.charset;
    engine.password = password(a.password);
    let mut refused = 0;
    let mut anomalous = 0;
    for archive in &a.archives {
        let bar = Bar::new(quiet, &archive.display().to_string());
        let started = Instant::now();
        let tested = engine
            .test(archive, &(bar.clone() as Arc<dyn Progress>))
            .with_context(|| format!("testing `{}`", archive.display()))?;
        bar.finish();
        warn_all(&tested.warnings);
        refused += tested.refused.len();
        if a.strict {
            let found = engine
                .audit(archive)
                .with_context(|| format!("checking `{}`", archive.display()))?;
            for f in &found {
                eprintln!("anomaly: {}: {f}", archive.display());
            }
            anomalous += usize::from(!found.is_empty());
        }
        if !quiet {
            let status = if tested.refused.is_empty() {
                "OK"
            } else {
                "OK except unsafe entries"
            };
            eprintln!(
                "{}: {status}  [{}]  {} files, {} nested archives, {}{}",
                archive.display(),
                layer_names(&tested.layers),
                tested.files,
                tested.nested,
                HumanBytes(tested.bytes),
                rate(tested.bytes, started.elapsed()),
            );
        }
    }
    unsafe_skipped(refused)?;
    match anomalous {
        0 => Ok(()),
        1 => bail!("1 archive has structural anomalies"),
        n => bail!("{n} archives have structural anomalies"),
    }
}

/// The directory holding `archive` (`.` for a bare file name).
fn archive_dir(archive: &std::path::Path) -> PathBuf {
    archive
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), std::path::Path::to_path_buf)
}

fn warn_all(warnings: &[String]) {
    for w in warnings {
        eprintln!("warning: {w}");
    }
}

fn info(engine: &Engine) {
    println!(
        "baler {} ({})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH
    );
    println!("threads: {}", engine.threads);
    let features = Features::get().names();
    println!(
        "cpu: {}",
        if features.is_empty() {
            "baseline".into()
        } else {
            features.join(" ")
        }
    );
    println!("\nformat   read  write");
    for (format, read, write) in baler_engine::supported() {
        let mark = |b| if b { "yes" } else { " - " };
        println!("{:<8} {:<5} {}", format.name(), mark(read), mark(write));
    }
    println!(
        "\ncommunity: {}",
        hyperlink("Discord", baler_core::links::DISCORD)
    );
}

/// A clickable OSC 8 link on terminals that understand it, the plain URL otherwise. The
/// legacy Windows console prints escape sequences literally, so on Windows only Windows
/// Terminal (`WT_SESSION`) and terminals announcing themselves (`TERM_PROGRAM`) get links.
fn hyperlink(label: &str, url: &str) -> String {
    let capable = !cfg!(windows)
        || std::env::var_os("WT_SESSION").is_some()
        || std::env::var_os("TERM_PROGRAM").is_some();
    if capable && std::env::var_os("NO_HYPERLINKS").is_none() && std::io::stdout().is_terminal() {
        format!("\x1b]8;;{url}\x1b\\{label} ({url})\x1b]8;;\x1b\\")
    } else {
        url.to_owned()
    }
}

fn layer_names(layers: &[Format]) -> String {
    let names: Vec<_> = layers.iter().map(|f| f.name()).collect();
    names.join(".")
}

fn rate(bytes: u64, elapsed: Duration) -> String {
    let secs = elapsed.as_secs_f64();
    if secs < 0.001 {
        return String::new();
    }
    let took = if secs < 60.0 {
        format!("{secs:.2}s")
    } else {
        HumanDuration(elapsed).to_string()
    };
    format!(
        " in {took} ({}/s)",
        HumanBytes((bytes as f64 / secs) as u64)
    )
}

fn parse_level(s: &str) -> Result<Level, String> {
    match s {
        "fastest" | "fast" => Ok(Level::Fastest),
        "default" => Ok(Level::Default),
        "best" | "max" => Ok(Level::Best),
        n => n
            .parse()
            .map(Level::Exact)
            .map_err(|_| format!("invalid level `{n}`")),
    }
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let num: u64 = num.parse().map_err(|_| format!("invalid size `{s}`"))?;
    let shift = match unit
        .trim()
        .to_ascii_uppercase()
        .trim_end_matches(['B', 'I'])
    {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("invalid size unit in `{s}`")),
    };
    num.checked_mul(1 << shift)
        .ok_or_else(|| format!("size `{s}` is too large"))
}

/// Progress bar on stderr; inert when quiet or not a terminal. While creating, the
/// message gains the live size saving (`out.7z (62% smaller)`).
struct Bar {
    progress: Option<ProgressBar>,
    label: String,
    written: AtomicU64,
}

impl Bar {
    fn new(quiet: bool, label: &str) -> Arc<Self> {
        let inert = Self {
            progress: None,
            label: label.to_owned(),
            written: AtomicU64::new(0),
        };
        if quiet || !std::io::stderr().is_terminal() {
            return Arc::new(inert);
        }
        let bar = ProgressBar::new(0).with_message(label.to_owned());
        bar.set_style(
            ProgressStyle::with_template(
                "{msg} {wide_bar:.cyan/blue} {percent:>3}% {bytes}/{total_bytes} {binary_bytes_per_sec} [{elapsed_precise}] {eta}",
            )
            .expect("valid template")
            .progress_chars("━╸─"),
        );
        bar.enable_steady_tick(Duration::from_millis(100));
        Arc::new(Self {
            progress: Some(bar),
            ..inert
        })
    }

    fn finish(&self) {
        if let Some(b) = &self.progress {
            b.finish_and_clear();
        }
    }
}

impl Progress for Bar {
    fn set_total(&self, bytes: u64) {
        if let Some(b) = &self.progress {
            b.set_length(bytes);
        }
    }

    fn advance(&self, bytes: u64) {
        if let Some(b) = &self.progress {
            b.inc(bytes);
        }
    }

    fn written(&self, bytes: u64) {
        let written = self.written.fetch_add(bytes, Relaxed) + bytes;
        if let Some(b) = &self.progress {
            // After the first MiB of input; before that, encoder buffers flatter it.
            let read = b.position();
            if read >= 1 << 20 && written < read {
                let smaller = (1.0 - written as f64 / read as f64) * 100.0;
                b.set_message(format!("{} ({smaller:.0}% smaller)", self.label));
            }
        }
    }

    fn wants_total(&self) -> bool {
        self.progress.is_some()
    }

    fn warn(&self, message: &str) {
        match &self.progress {
            Some(b) => b.println(format!("warning: {message}")),
            None => eprintln!("warning: {message}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick(start: Start, args: &[&str], terminal: bool, display: bool) -> (Mode, usize) {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        choose(start, &args, terminal, display)
    }

    #[test]
    fn leading_flag_forces_the_interface() {
        assert_eq!(pick(Start::Auto, &["--gui"], true, true), (Mode::Gui, 1));
        assert_eq!(
            pick(Start::Auto, &["--gui", "a.zip"], true, false),
            (Mode::Gui, 1)
        );
        assert_eq!(
            pick(Start::Gui, &["--cli", "x", "a.zip"], false, true),
            (Mode::Cli, 1)
        );
        assert_eq!(pick(Start::Auto, &["--cli"], false, true), (Mode::Cli, 1));
        // Only first: later it is an ordinary (here unknown) option for clap to reject.
        assert_eq!(
            pick(Start::Auto, &["x", "--gui"], false, true),
            (Mode::Cli, 0)
        );
    }

    #[test]
    fn arguments_mean_the_command_line() {
        assert_eq!(
            pick(Start::Auto, &["x", "a.zip"], false, true),
            (Mode::Cli, 0)
        );
        assert_eq!(
            pick(Start::Auto, &["l", "a.zip"], true, true),
            (Mode::Cli, 0)
        );
    }

    #[test]
    fn bare_start_depends_on_how_baler_was_started() {
        // Typed in a terminal: help (clap prints it, with the `--gui` hint).
        assert_eq!(pick(Start::Auto, &[], true, true), (Mode::Cli, 0));
        // No display to open a window on (cron, plain SSH): help.
        assert_eq!(pick(Start::Auto, &[], false, false), (Mode::Cli, 0));
        let gui = if cfg!(feature = "gui") {
            Mode::Gui
        } else {
            Mode::Cli
        };
        assert_eq!(pick(Start::Auto, &[], false, true), (gui, 0));
    }

    #[test]
    fn windowed_build_defaults_to_the_gui() {
        let gui = || {
            if cfg!(feature = "gui") {
                Mode::Gui
            } else {
                Mode::Cli
            }
        };
        assert_eq!(pick(Start::Gui, &[], true, true), (gui(), 0));
        assert_eq!(pick(Start::Gui, &["a.zip"], false, true), (gui(), 0));
    }
}
