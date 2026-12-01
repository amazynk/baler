//! Zip: kept entries are copied raw (compressed bytes, descriptors, encryption and all);
//! only added files are compressed, through the regular parallel writer. When the archive
//! has encrypted entries and the engine has their password, added files are encrypted with
//! it too (`WinZip` AES-256).

use std::io::BufWriter;

use baler_core::{
    ArchivePath, ArchiveWriter, Error, Result,
    io::{BUF_SIZE, Blob},
};
use baler_format_zip::{RawEntry, RawZip, ZipOut};

use super::{
    Ctx, Edited, Guarded, add_all, added_bytes,
    plan::{Fate, Plan},
};

pub(super) fn rewrite(
    blob: &Blob,
    mut plan: Plan,
    out: Guarded,
    ctx: &Ctx<'_>,
    edited: &mut Edited,
) -> Result<()> {
    let mut source = blob.reader().with_cancel(ctx.cancel().clone());
    let raw = RawZip::read(&mut source)?;
    let mut fates = Vec::with_capacity(raw.entries().len());
    let names = raw.names(ctx.engine.name_charset);
    for (entry, name) in raw.entries().iter().zip(&names) {
        fates.push(match path(name) {
            Some(p) => plan.original(&p, entry.is_dir())?,
            // Names baler would not extract are left exactly as they are.
            None => Fate::Keep,
        });
    }
    let comment = match plan.comment() {
        Some(new) => new.unwrap_or_default().as_bytes().to_vec(),
        None => raw.comment().to_vec(),
    };
    let additions = plan.finish()?;
    let kept: u64 = raw
        .entries()
        .iter()
        .zip(&fates)
        .filter(|(_, f)| **f != Fate::Drop)
        .map(|(e, _)| e.compressed_size())
        .sum();
    ctx.progress.set_total(kept + added_bytes(&additions));

    let engine = ctx.engine;
    let encrypted = raw.entries().iter().any(RawEntry::is_encrypted);
    let adds_files = additions.iter().any(|a| a.entry.is_file());
    let password = match engine.password.as_deref() {
        Some(password) if encrypted && adds_files => {
            // Never encrypt new files under a password the old ones do not open with.
            if raw.check_password(&mut source, password)? == Some(false) {
                return Err(Error::wrong_password("the archive's encrypted entries"));
            }
            Some(password)
        }
        None if encrypted && adds_files => {
            ctx.warn(
                edited,
                "the archive has encrypted entries, but no password was given: \
                 added files are not encrypted"
                    .into(),
            );
            None
        }
        _ => None,
    };
    let mut writer = ZipOut::new(
        BufWriter::with_capacity(BUF_SIZE, out),
        ctx.level,
        engine.threads,
    )
    .with_password(password)
    .with_comment(&comment)?;
    for (entry, fate) in raw.entries().iter().zip(fates) {
        ctx.cancel().check()?;
        let rename = match fate {
            Fate::Drop => {
                edited.removed += 1;
                continue;
            }
            Fate::Keep => None,
            Fate::Move(to) if entry.is_dir() => Some(format!("{to}/")),
            Fate::Move(to) => Some(to.to_string()),
        };
        writer.copy_raw(&mut source, entry, rename.as_deref(), &**ctx.progress)?;
        edited.copied += 1;
        edited.renamed += u64::from(rename.is_some());
    }
    add_all(&mut writer, &additions, ctx, edited)?;
    Box::new(writer).finish()
}

fn path(name: &str) -> Option<ArchivePath> {
    if ArchivePath::is_root(name) {
        return None;
    }
    ArchivePath::new(name).ok()
}
