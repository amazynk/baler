//! Single-stream compressors from outside the mainstream (lane A): their codecs, and the
//! file-name hints that let formats without a magic number (LZMA-alone, Brotli, zlib) be
//! recognised while peeling layers.

use baler_codec_brotli::Brotli;
use baler_codec_compress::Compress;
use baler_codec_freeze::Freeze;
use baler_codec_lzfse::Lzfse;
use baler_codec_lzma_alone::LzmaAlone;
use baler_codec_lzop::Lzop;
use baler_codec_mscompress::{Kwaj, Szdd};
use baler_codec_pack::Pack;
use baler_codec_pbzx::Pbzx;
use baler_codec_snappy::Snappy;
use baler_codec_zlib::Zlib;
use baler_core::{Codec, Format};

/// Every format this module supplies a codec for.
pub(crate) const FORMATS: &[Format] = &[
    Format::Compress,
    Format::Pack,
    Format::Freeze,
    Format::Szdd,
    Format::Kwaj,
    Format::Lzop,
    Format::Lzma,
    Format::Lzfse,
    Format::Pbzx,
    Format::Snappy,
    Format::Brotli,
    Format::Zlib,
];

pub(crate) fn codec(format: Format) -> Option<&'static dyn Codec> {
    Some(match format {
        Format::Compress => &Compress,
        Format::Pack => &Pack,
        Format::Freeze => &Freeze,
        Format::Szdd => &Szdd,
        Format::Kwaj => &Kwaj,
        Format::Lzop => &Lzop,
        Format::Lzma => &LzmaAlone,
        Format::Lzfse => &Lzfse,
        Format::Pbzx => &Pbzx,
        Format::Snappy => &Snappy,
        Format::Brotli => &Brotli,
        Format::Zlib => &Zlib,
        _ => return None,
    })
}

/// The layers a file name implies, innermost first (empty without a name).
pub(crate) fn from_name(name: Option<&str>) -> Vec<Format> {
    name.map_or_else(Vec::new, Format::from_file_name)
}

/// Sniffs `head`, the start of what is left after peeling `peeled` (outermost first). When
/// nothing has a magic number there, falls back to a name-gated format if the file name
/// (`hints`, innermost first) puts one at this depth and its header is plausible.
pub(crate) fn sniff(head: &[u8], hints: &[Format], peeled: &[Format]) -> Option<Format> {
    Format::sniff(head).or_else(|| {
        let depth = peeled.len();
        if hints.len() <= depth || !hints.iter().rev().zip(peeled).all(|(h, p)| h == p) {
            return None;
        }
        let expected = hints[hints.len() - 1 - depth];
        (expected.is_name_gated() && expected.plausible_header(head)).then_some(expected)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_gated_formats_need_their_name_and_a_plausible_header() {
        let lzma = [
            0x5d, 0, 0, 0x80, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0,
        ];
        let hints = from_name(Some("x.tar.lzma"));
        assert_eq!(sniff(&lzma, &hints, &[]), Some(Format::Lzma));
        assert_eq!(sniff(&lzma, &from_name(Some("x.tar")), &[]), None);
        assert_eq!(sniff(&lzma, &[], &[]), None);
        // Under a gzip layer, `.lzma.gz`.
        let hints = from_name(Some("x.lzma.gz"));
        assert_eq!(sniff(&lzma, &hints, &[Format::Gzip]), Some(Format::Lzma));
        assert_eq!(sniff(&lzma, &hints, &[Format::Zstd]), None);
        // Not a plausible LZMA header.
        assert_eq!(sniff(&[0xff; 13], &from_name(Some("x.lzma")), &[]), None);
        // zlib and brotli.
        assert_eq!(
            sniff(b"x\x9c\xcbH", &from_name(Some("x.zz")), &[]),
            Some(Format::Zlib)
        );
        assert_eq!(sniff(b"x\x9d", &from_name(Some("x.zz")), &[]), None);
        assert_eq!(
            sniff(&[0x1b, 0x03], &from_name(Some("page.html.br")), &[]),
            Some(Format::Brotli)
        );
    }
}
