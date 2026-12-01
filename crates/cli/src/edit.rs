//! `add`, `rm`, `mv` and `mkdir` edit archives in place; `convert` rewrites one in another
//! format.

use std::{
    io::{Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

use anyhow::{Context, Result, bail};
use baler_core::{ArchivePath, Format, Level, NoProgress, Progress};
use baler_engine::{Conflict, CreateOptions, EditOp, EditOptions, Engine, Location};
use clap::Args;
use indicatif::HumanBytes;

use crate::{Bar, NamesArgs, layer_names, parse_level, password, warn_all};

#[derive(Args)]
pub(crate) struct Target {
    /// The archive to change; it is replaced only once the edit is complete.
    archive: PathBuf,
    /// Edit the archive stored at this entry instead (repeat to go deeper), e.g.
    /// `--in site.zip` for `site.zip` inside a `.tar.zst`.
    #[arg(long = "in", value_name = "ENTRY", value_parser = parse_path)]
    nested: Vec<ArchivePath>,
    /// Password for encrypted entries and 7z headers (or set `BALER_PASSWORD`). Files added
    /// to a zip with encrypted entries are encrypted with it too.
    #[arg(short, long, env = "BALER_PASSWORD", hide_env_values = true)]
    password: Option<String>,
}

#[derive(Args)]
pub(crate) struct AddArgs {
    #[command(flatten)]
    target: Target,
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Directory inside the archive to add into (default: the root).
    #[arg(long, value_parser = parse_path)]
    to: Option<ArchivePath>,
    /// Replace entries that already exist.
    #[arg(long, conflicts_with = "skip_existing")]
    overwrite: bool,
    /// Keep entries that already exist.
    #[arg(long)]
    skip_existing: bool,
    /// Compression level for the added files: fastest | default | best | a number.
    #[arg(short, long, default_value = "default", value_parser = parse_level)]
    level: Level,
    #[command(flatten)]
    meta: crate::CreateMetaArgs,
}

#[derive(Args)]
pub(crate) struct RmArgs {
    #[command(flatten)]
    target: Target,
    /// Entries to remove; directories go with everything in them.
    #[arg(required = true, value_parser = parse_path)]
    entries: Vec<ArchivePath>,
}

#[derive(Args)]
pub(crate) struct MvArgs {
    #[command(flatten)]
    target: Target,
    #[arg(value_parser = parse_path)]
    from: ArchivePath,
    /// The new path (not a directory to move into).
    #[arg(value_parser = parse_path)]
    to: ArchivePath,
}

#[derive(Args)]
pub(crate) struct MkdirArgs {
    #[command(flatten)]
    target: Target,
    #[arg(required = true, value_parser = parse_path)]
    dirs: Vec<ArchivePath>,
}

#[derive(Args)]
pub(crate) struct CommentArgs {
    #[command(flatten)]
    target: Target,
    /// The new comment; `-` reads it from standard input. Without it, the current comment
    /// is printed.
    #[arg(conflicts_with = "remove")]
    text: Option<String>,
    /// Remove the comment.
    #[arg(long)]
    remove: bool,
    #[command(flatten)]
    names: NamesArgs,
}

#[derive(Args)]
pub(crate) struct ConvertArgs {
    input: PathBuf,
    /// The new archive; its format follows the extension (.zip, .7z, .tar.zst ...).
    output: PathBuf,
    /// fastest | default | best | a number.
    #[arg(short, long, default_value = "default", value_parser = parse_level)]
    level: Level,
    /// Layer stack overriding the extension, e.g. `tar.zst`.
    #[arg(short = 'F', long)]
    format: Option<String>,
    /// Replace an existing output file.
    #[arg(short, long)]
    force: bool,
    /// Password of the input's encrypted entries (or set `BALER_PASSWORD`).
    #[arg(long, env = "BALER_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    /// Encrypt the output with this password (AES-256): a zip's file contents, or a 7z's
    /// contents and names. Not taken from `BALER_PASSWORD`; give `--password` too to carry
    /// an encrypted input's password over.
    #[arg(short = 'p', long)]
    new_password: Option<String>,
}

pub(crate) fn add(engine: Engine, quiet: bool, a: AddArgs) -> Result<()> {
    let opts = EditOptions {
        conflict: if a.overwrite {
            Conflict::Replace
        } else if a.skip_existing {
            Conflict::Skip
        } else {
            Conflict::Error
        },
        level: a.level,
        meta: a.meta.into(),
    };
    let op = EditOp::Add {
        sources: a.paths,
        into: a.to,
    };
    run(engine, quiet, a.target, &[op], &opts)
}

pub(crate) fn rm(engine: Engine, quiet: bool, a: RmArgs) -> Result<()> {
    let ops: Vec<_> = a.entries.into_iter().map(EditOp::Delete).collect();
    run(engine, quiet, a.target, &ops, &EditOptions::default())
}

pub(crate) fn mv(engine: Engine, quiet: bool, a: MvArgs) -> Result<()> {
    let op = EditOp::Rename {
        from: a.from,
        to: a.to,
    };
    run(engine, quiet, a.target, &[op], &EditOptions::default())
}

pub(crate) fn mkdir(engine: Engine, quiet: bool, a: MkdirArgs) -> Result<()> {
    let ops: Vec<_> = a.dirs.into_iter().map(EditOp::NewFolder).collect();
    run(engine, quiet, a.target, &ops, &EditOptions::default())
}

pub(crate) fn comment(mut engine: Engine, quiet: bool, a: CommentArgs) -> Result<()> {
    engine.name_charset = a.names.charset;
    let text = match a.text.as_deref() {
        None if !a.remove => {
            engine.password = password(a.target.password.clone());
            let location = Location {
                file: a.target.archive.clone(),
                nested: a.target.nested.clone(),
            };
            let progress: Arc<dyn Progress> = Arc::new(NoProgress);
            let index = engine
                .open_location(&location, &progress)
                .and_then(|archive| archive.index(&progress, &mut |_| {}))
                .with_context(|| format!("reading `{}`", location.file.display()))?;
            if let Some(comment) = index.comment {
                let mut out = std::io::stdout().lock();
                out.write_all(comment.as_bytes())?;
                if !comment.ends_with('\n') {
                    out.write_all(b"\n")?;
                }
            } else if !quiet {
                eprintln!("{}: no comment", location.file.display());
            }
            return Ok(());
        }
        None => None,
        Some("-") => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .context("reading the comment from standard input")?;
            Some(text)
        }
        Some(text) => Some(text.to_owned()),
    };
    let op = EditOp::SetComment(text.filter(|t| !t.is_empty()));
    run(engine, quiet, a.target, &[op], &EditOptions::default())
}

pub(crate) fn convert(mut engine: Engine, quiet: bool, a: ConvertArgs) -> Result<()> {
    engine.password = password(a.password);
    let layers = a.format.map(|f| Format::from_file_name(&format!("x.{f}")));
    if layers.as_ref().is_some_and(Vec::is_empty) {
        bail!("unknown --format");
    }
    let opts = CreateOptions {
        level: a.level,
        layers,
        overwrite: a.force,
        password: password(a.new_password),
        volume_size: None,
        ..CreateOptions::default()
    };
    let bar = Bar::new(quiet, &a.output.display().to_string());
    let started = Instant::now();
    let done = engine
        .convert(
            &a.input,
            &a.output,
            &opts,
            &(bar.clone() as Arc<dyn Progress>),
        )
        .with_context(|| format!("converting `{}`", a.input.display()))?;
    bar.finish();
    warn_all(&done.warnings);
    if !quiet {
        eprintln!(
            "{} -> {}  [{}]  {} entries, {} -> {} in {:.2}s",
            a.input.display(),
            done.path.display(),
            layer_names(&done.layers),
            done.entries,
            HumanBytes(done.bytes_in),
            HumanBytes(done.bytes_out),
            started.elapsed().as_secs_f64(),
        );
    }
    Ok(())
}

fn run(
    mut engine: Engine,
    quiet: bool,
    target: Target,
    ops: &[EditOp],
    options: &EditOptions,
) -> Result<()> {
    engine.password = password(target.password);
    let location = Location {
        file: target.archive,
        nested: target.nested,
    };
    let shown = location.file.display().to_string();
    let bar = Bar::new(quiet, &shown);
    let started = Instant::now();
    let done = engine
        .edit_at(&location, ops, options, &(bar.clone() as Arc<dyn Progress>))
        .with_context(|| format!("editing `{shown}`"))?;
    bar.finish();
    warn_all(&done.warnings);
    if !quiet {
        let mut parts = vec![format!("{} kept as is", done.copied)];
        for (n, what) in [
            (done.reencoded, "recompressed"),
            (done.added, "added"),
            (done.removed, "removed"),
            (done.renamed, "renamed"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {what}"));
            }
        }
        eprintln!(
            "{shown}  [{}]  {}, now {} in {:.2}s",
            layer_names(&done.layers),
            parts.join(", "),
            HumanBytes(done.bytes_out),
            started.elapsed().as_secs_f64(),
        );
    }
    Ok(())
}

fn parse_path(s: &str) -> Result<ArchivePath, String> {
    ArchivePath::new(s).map_err(|e| e.to_string())
}
