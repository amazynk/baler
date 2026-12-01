//! Editing support: untouched blocks are copied packed, byte for byte; entries from blocks
//! that lost an entry are decoded and compressed again with their metadata intact.

use std::io::{self, Read, Seek, Write};

use baler_core::{Data, Entry, Error, Progress, Result};
use sevenz_rust2::EncoderMethod;

use crate::{
    SevenZIndex, SevenZOut,
    read::{metadata, sz_err},
    write::Item,
};

impl SevenZIndex {
    /// The block holding entry `index`'s data, `None` for entries without data.
    #[must_use]
    pub fn data_block(&self, index: usize) -> Option<usize> {
        let file = self.archive.files.get(index)?;
        if !file.has_stream {
            return None;
        }
        self.archive
            .stream_map
            .file_block_index
            .get(index)
            .copied()
            .flatten()
    }

    /// Whether any block is AES-encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.archive.blocks.iter().any(|b| {
            b.coders
                .iter()
                .any(|c| c.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
        })
    }

    /// Whether the header (names included) is AES-encrypted, as with `7z -mhe=on`.
    #[must_use]
    pub fn header_encrypted(&self) -> bool {
        self.archive.header_encrypted
    }

    /// Checks the archive's password by decoding its smallest encrypted block in full (the
    /// CRCs catch a wrong key). `Ok` when it opens, or when nothing is encrypted.
    pub fn check_password(&self) -> Result<()> {
        let smallest = self
            .run_blocks
            .iter()
            .flatten()
            .copied()
            .filter(|&b| self.block_encrypted(b))
            .min_by_key(|&b| self.packed_size(b));
        let Some(block) = smallest else {
            return Ok(());
        };
        self.visit_block(block, &mut |_, _, reader| {
            io::copy(reader, &mut io::sink()).map_err(baler_core::error::from_io)?;
            Ok(())
        })
    }

    /// Like [`baler_core::IndexedArchive::entry`], but never decodes symlink targets.
    pub fn shallow_entry(&self, index: usize) -> Result<Entry> {
        let file = self
            .archive
            .files
            .get(index)
            .ok_or_else(|| Error::Invalid(format!("no 7z entry {index}")))?;
        metadata(file)
    }

    /// Packed size of a block, for progress.
    #[must_use]
    pub fn packed_size(&self, block: usize) -> u64 {
        let firsts = self.archive.stream_map.block_first_pack_stream_index();
        let sizes = self.archive.pack_sizes();
        let start = firsts.get(block).copied().unwrap_or(sizes.len());
        let end = firsts.get(block + 1).copied().unwrap_or(sizes.len());
        sizes.get(start..end).map_or(0, |s| s.iter().sum())
    }

    /// Decodes one block, passing each entry with data with its index (symlinks with their
    /// target in [`Entry::kind`] and an empty reader).
    pub fn visit_block(
        &self,
        block: usize,
        visitor: &mut dyn FnMut(usize, Entry, &mut dyn Read) -> Result<()>,
    ) -> Result<()> {
        let run = self
            .run_blocks
            .iter()
            .position(|b| *b == Some(block))
            .ok_or_else(|| Error::Invalid(format!("no 7z block {block}")))?;
        self.cursor_impl().visit_run_at(run, visitor)
    }
}

impl<W: Write + Seek + Send> SevenZOut<W> {
    /// With a password, whether the header is encrypted too (the default). Editing keeps
    /// the original archive's choice.
    pub fn set_header_encrypted(&mut self, on: bool) {
        self.out.set_encrypt_header(on && self.is_encrypted());
    }

    /// Copies a block of `index` as it is encoded, without decoding it. `name` gives the new
    /// name of each entry in it by index; their other metadata is kept.
    pub fn copy_block(
        &mut self,
        index: &SevenZIndex,
        block: usize,
        mut name: impl FnMut(usize) -> String,
        progress: &dyn Progress,
    ) -> Result<()> {
        // Raw blocks go straight to the output, so everything queued before must land first.
        self.dispatch()?;
        self.drain(0, progress)?;
        let mut names = (0..index.archive.files.len())
            .filter(|&i| index.data_block(i) == Some(block))
            .map(&mut name)
            .collect::<Vec<_>>()
            .into_iter();
        let mut source = index.source.clone();
        self.out
            .push_raw_block(&index.archive, block, &mut source, |_| {
                names.next().unwrap_or_default()
            })
            .map_err(sz_err)?;
        progress.advance(index.packed_size(block));
        Ok(())
    }

    /// Adds entry `index` of another archive under `name`, keeping its metadata (times,
    /// attributes). Entries with data are compressed again from `data`.
    pub fn copy_entry(
        &mut self,
        index: &SevenZIndex,
        at: usize,
        name: String,
        data: Data,
        size: u64,
        progress: &dyn Progress,
    ) -> Result<()> {
        let mut entry = index
            .archive
            .files
            .get(at)
            .ok_or_else(|| Error::Invalid(format!("no 7z entry {at}")))?
            .clone();
        entry.name = name;
        if entry.has_stream {
            self.push(entry, data, size, progress)
        } else {
            self.queue.push_back(Item::Empty(entry));
            Ok(())
        }
    }
}
