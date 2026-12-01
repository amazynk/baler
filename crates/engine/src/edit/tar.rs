//! Tar: one streaming pass. Kept records are copied verbatim, renamed ones get new headers
//! in front of their unchanged data, and additions are appended by the regular writer.

use std::io::Read;

use baler_core::{ArchiveWriter, Encoder, EntryKind, Result};
use baler_format_tar::{TarScan, TarWriter};

use super::{
    Ctx, Edited, add_all,
    plan::{Fate, Plan},
};

pub(super) fn rewrite(
    input: Box<dyn Read + Send>,
    mut plan: Plan,
    output: Box<dyn Encoder>,
    ctx: &Ctx<'_>,
    edited: &mut Edited,
) -> Result<()> {
    let mut writer = TarWriter::new(output, ctx.engine.threads);
    // Names decode as listing decodes them (the engine's override, else detected).
    let mut scan = TarScan::with_charset(input, ctx.engine.name_charset)?;
    while let Some(record) = scan.next_record()? {
        ctx.cancel().check()?;
        let Some(entry) = record.entry() else {
            writer.raw().write_all(record.header())?;
            scan.copy_data(writer.raw())?;
            continue;
        };
        let fate = plan.original(&entry.path, entry.kind == EntryKind::Dir)?;
        // Hard links name their target, which may have moved or gone.
        let link = match &entry.kind {
            EntryKind::Hardlink(target) if fate != Fate::Drop => match plan.trace(target) {
                Some(moved) if moved != *target => Some(moved),
                Some(_) => None,
                None => {
                    ctx.warn(
                        edited,
                        format!("hard link `{}` points to removed `{target}`", entry.path),
                    );
                    None
                }
            },
            _ => None,
        };
        match (fate, link) {
            (Fate::Drop, _) => {
                edited.removed += 1;
                continue;
            }
            (Fate::Keep, None) => writer.raw().write_all(record.header())?,
            (fate, link) => {
                let path = match fate {
                    Fate::Move(p) => Some(p),
                    _ => None,
                };
                edited.renamed += u64::from(path.is_some());
                writer
                    .raw()
                    .write_all(&record.renamed(path.as_ref(), link.as_ref())?)?;
            }
        }
        scan.copy_data(writer.raw())?;
        edited.copied += 1;
    }
    scan.finish()?;
    let additions = plan.finish()?;
    let mut writer: Box<dyn ArchiveWriter + '_> = Box::new(writer);
    add_all(&mut *writer, &additions, ctx, edited)?;
    writer.finish()
}
