//! 7z: solid blocks whose entries all stay are copied packed (renames only touch the
//! header). A block that lost an entry is decoded once and its remaining entries compressed
//! again, keeping their metadata; additions go through the regular parallel writer.
//!
//! Encrypted archives (with the password) stay encrypted: copied blocks keep their AES
//! layer, and re-encoded blocks and additions are encrypted with the engine's password once
//! it is checked against an existing block; the header is encrypted when it was before.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufWriter, Read, Write},
    path::Path,
    sync::Arc,
};

use baler_core::{
    ArchiveWriter, Data, Entry, EntryKind, Error, IndexedArchive, Result,
    io::{BUF_SIZE, Blob},
};
use baler_format_sevenz::{SevenZIndex, SevenZOut};
use tempfile::TempDir;

use super::{
    Ctx, Edited, Guarded, add_all, added_bytes,
    plan::{Fate, Plan},
};

/// Entries of re-encoded blocks up to this size stay in memory; larger ones are spilled.
const IN_MEMORY: u64 = 64 << 10;

/// Which blocks can be copied packed and which must be decoded.
struct Layout {
    fates: Vec<Fate>,
    copied: Vec<usize>,
    partial: Vec<usize>,
}

impl Layout {
    fn new(index: &SevenZIndex, plan: &mut Plan) -> Result<Self> {
        let mut fates = Vec::with_capacity(index.len());
        // Per block: (entries kept, entries dropped).
        let mut blocks: BTreeMap<usize, (u64, u64)> = BTreeMap::new();
        for i in 0..index.len() {
            let fate = match index.shallow_entry(i) {
                Ok(e) => plan.original(&e.path, e.kind == EntryKind::Dir)?,
                Err(_) => Fate::Keep,
            };
            if let Some(b) = index.data_block(i) {
                let counts = blocks.entry(b).or_default();
                if fate == Fate::Drop {
                    counts.1 += 1;
                } else {
                    counts.0 += 1;
                }
            }
            fates.push(fate);
        }
        let pick = |want: fn(u64, u64) -> bool| {
            blocks
                .iter()
                .filter(|(_, (kept, dropped))| want(*kept, *dropped))
                .map(|(b, _)| *b)
                .collect()
        };
        Ok(Self {
            fates,
            copied: pick(|_, dropped| dropped == 0),
            partial: pick(|kept, dropped| kept > 0 && dropped > 0),
        })
    }

    fn is_copied(&self, index: &SevenZIndex, i: usize) -> bool {
        index
            .data_block(i)
            .is_none_or(|b| self.copied.binary_search(&b).is_ok())
    }

    fn name(&self, index: &SevenZIndex, i: usize) -> String {
        match &self.fates[i] {
            Fate::Move(p) => p.to_string(),
            _ => index
                .shallow_entry(i)
                .map_or_else(|_| String::new(), |e| e.path.to_string()),
        }
    }

    /// Bytes the writer will report: packed blocks plus data compressed again.
    fn work(&self, index: &SevenZIndex) -> u64 {
        let copied: u64 = self.copied.iter().map(|&b| index.packed_size(b)).sum();
        let reencoded: u64 = (0..index.len())
            .filter(|&i| self.fates[i] != Fate::Drop && !self.is_copied(index, i))
            .filter_map(|i| index.shallow_entry(i).ok())
            .map(|e| e.size)
            .sum();
        copied + reencoded
    }
}

pub(super) fn rewrite(
    blob: &Blob,
    mut plan: Plan,
    out: Guarded,
    ctx: &Ctx<'_>,
    edited: &mut Edited,
) -> Result<()> {
    let engine = ctx.engine;
    let source = blob.reader().with_cancel(ctx.cancel().clone());
    let index = SevenZIndex::open(source, engine.password.as_deref(), engine.threads)?;
    let layout = Layout::new(&index, &mut plan)?;
    let additions = plan.finish()?;
    let password = match engine.password.as_deref() {
        Some(password) if index.is_encrypted() => {
            // Never encrypt new data (or the header) under a password the old blocks do
            // not open with.
            index.check_password().map_err(|e| match e {
                Error::WrongPassword { or_corrupt, .. } => Error::WrongPassword {
                    what: "the archive's encrypted blocks".into(),
                    or_corrupt,
                },
                other => other,
            })?;
            Some(password)
        }
        None if index.is_encrypted() && additions.iter().any(|a| a.entry.is_file()) => {
            ctx.warn(
                edited,
                "the archive has encrypted blocks, but no password was given: \
                 added files are not encrypted"
                    .into(),
            );
            None
        }
        _ => None,
    };
    ctx.progress
        .set_total(layout.work(&index) + added_bytes(&additions));

    // Encrypted: packed blocks are copied as they are, everything compressed here is
    // encrypted with the same password.
    let mut writer = SevenZOut::with_password(
        BufWriter::with_capacity(BUF_SIZE, out),
        ctx.level,
        engine.threads,
        password,
    )?;
    // A plain header stays plain (only the data is encrypted), an encrypted one encrypted.
    writer.set_header_encrypted(index.header_encrypted());
    let progress = &**ctx.progress;
    // Packed blocks first: they bypass the writer's queue, so nothing may be waiting in it.
    for &b in &layout.copied {
        ctx.cancel().check()?;
        writer.copy_block(&index, b, |i| layout.name(&index, i), progress)?;
    }
    for (i, fate) in layout.fates.iter().enumerate() {
        match fate {
            Fate::Drop => {
                edited.removed += 1;
                continue;
            }
            Fate::Move(_) => edited.renamed += 1,
            Fate::Keep => {}
        }
        if layout.is_copied(&index, i) {
            edited.copied += 1;
        } else {
            edited.reencoded += 1;
        }
        if index.data_block(i).is_none() {
            writer.copy_entry(&index, i, layout.name(&index, i), Data::None, 0, progress)?;
        }
    }
    // Spilled files must outlive the writer, which reads them until it finishes.
    let spill = TempDir::new_in(ctx.scratch)?;
    for &b in &layout.partial {
        ctx.cancel().check()?;
        index.visit_block(b, &mut |i, entry, reader| {
            if layout.fates[i] == Fate::Drop {
                return Ok(());
            }
            let size = entry.size;
            let data = buffer(&entry, reader, &spill.path().join(i.to_string()))?;
            writer.copy_entry(&index, i, layout.name(&index, i), data, size, progress)
        })?;
    }
    add_all(&mut writer, &additions, ctx, edited)?;
    Box::new(writer).finish()
}

/// Holds a decoded entry until the writer compresses it: in memory, or in `spill`.
fn buffer(entry: &Entry, reader: &mut dyn Read, spill: &Path) -> Result<Data> {
    Ok(match &entry.kind {
        EntryKind::Symlink(target) => Data::Bytes(Arc::from(target.as_bytes())),
        _ if entry.size <= IN_MEMORY => {
            let mut bytes = Vec::with_capacity(entry.size as usize);
            reader.read_to_end(&mut bytes)?;
            Data::Bytes(Arc::from(bytes))
        }
        _ => {
            let mut file = BufWriter::with_capacity(BUF_SIZE, File::create(spill)?);
            io::copy(reader, &mut file)?;
            file.flush()?;
            Data::Path(spill.to_owned())
        }
    })
}
