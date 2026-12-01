//! Previews. [`render`] turns the first bytes of an entry into the inspector's few lines
//! (highlighted JSON, plain text, or hex); [`pane`] decodes an entry for the preview pane:
//! an image (pure-Rust decoders from `image`, sizes and memory capped), text in UTF-8 or the
//! detected legacy charset, or a hex dump. Callers run [`pane`] on a worker thread.

use std::fmt::Write as _;

/// Colour of a run of preview text; matches `Span.tone` in the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Text = 0,
    Key = 1,
    Str = 2,
    Muted = 3,
}

pub type Line = Vec<(String, Tone)>;

/// Lines that fit the inspector's preview box.
pub const MAX_LINES: usize = 8;
/// Characters that fit one line of the preview box.
const MAX_COLS: usize = 36;
/// Bytes to request from the backend.
pub const HEAD_BYTES: usize = 4096;

pub fn render(name: &str, bytes: &[u8]) -> Vec<Line> {
    match as_text(bytes) {
        Some(text) if name.to_ascii_lowercase().ends_with(".json") => text_lines(text, json_spans),
        Some(text) => text_lines(text, |l| vec![(l.to_owned(), Tone::Text)]),
        None => hex(bytes),
    }
}

/// Whether [`render`] shows `bytes` as a hex dump (the inspector tucks those away).
#[must_use]
pub fn is_binary(bytes: &[u8]) -> bool {
    as_text(bytes).is_none()
}

/// The bytes as text, if they look like text (a cut-off last character is fine).
fn as_text(bytes: &[u8]) -> Option<&str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) if e.error_len().is_none() && bytes.len() - e.valid_up_to() < 4 => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let control = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    (control * 50 <= text.len().max(1)).then_some(text)
}

fn text_lines(text: &str, spans: impl Fn(&str) -> Line) -> Vec<Line> {
    text.lines()
        .take(MAX_LINES)
        .map(|l| {
            let l = l.replace('\t', "  ");
            spans(&clip(&l))
        })
        .collect()
}

fn clip(line: &str) -> String {
    if line.chars().count() <= MAX_COLS {
        line.to_owned()
    } else {
        let mut s: String = line.chars().take(MAX_COLS - 1).collect();
        s.push('…');
        s
    }
}

/// Colours JSON strings: keys (followed by `:`) and values differ.
fn json_spans(line: &str) -> Line {
    let mut out: Line = Vec::new();
    let mut plain = String::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '"' {
            let start = i;
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i = (i + 1).min(chars.len());
            let string: String = chars[start..i].iter().collect();
            let is_key = chars[i..].iter().find(|c| !c.is_whitespace()) == Some(&':');
            if !plain.is_empty() {
                out.push((std::mem::take(&mut plain), Tone::Text));
            }
            out.push((string, if is_key { Tone::Key } else { Tone::Str }));
        } else {
            plain.push(chars[i]);
            i += 1;
        }
    }
    if !plain.is_empty() {
        out.push((plain, Tone::Text));
    }
    out
}

/// `0000  ffd8 ffe1 2a9c 4578  ....*.Ex`
fn hex(bytes: &[u8]) -> Vec<Line> {
    bytes
        .chunks(8)
        .take(MAX_LINES)
        .enumerate()
        .map(|(row, chunk)| {
            let mut hex = String::new();
            for (i, b) in chunk.iter().enumerate() {
                if i > 0 && i % 2 == 0 {
                    hex.push(' ');
                }
                let _ = write!(hex, "{b:02x}");
            }
            let ascii: String = chunk
                .iter()
                .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
                .collect();
            vec![
                (format!("{:04x}  ", row * 8), Tone::Muted),
                (format!("{hex:<19}  "), Tone::Text),
                (ascii, Tone::Muted),
            ]
        })
        .collect()
}

/// The preview pane reads at most this much of an entry (images need all of it).
pub const PANE_MAX_BYTES: usize = 64 << 20;
/// Text shown in the pane: the first this many bytes.
pub const PANE_TEXT_BYTES: usize = 128 << 10;
/// Hex shown in the pane: the first this many bytes.
pub const PANE_HEX_BYTES: usize = 8 << 10;
/// Images are scaled down to fit this box for display.
const PANE_IMAGE_BOX: u32 = 1200;

/// What the preview pane shows for one entry.
#[derive(Debug, Clone)]
pub enum Pane {
    /// RGBA pixels, scaled to fit [`PANE_IMAGE_BOX`]; `source` is the original size.
    Image {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
        source: (u32, u32),
        format: &'static str,
    },
    /// Text lines, decoded with `charset`; `cut` when only the start is shown.
    Text {
        lines: Vec<Line>,
        charset: &'static str,
        cut: bool,
    },
    Hex {
        lines: Vec<Line>,
        cut: bool,
    },
    Empty,
}

/// Image formats the pane decodes, by extension (content is sniffed too).
#[must_use]
pub fn is_image_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".tif", ".tiff",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
}

/// How many bytes the pane needs for `name` (of `size` bytes).
#[must_use]
pub fn pane_bytes(name: &str, size: u64) -> usize {
    if is_image_name(name) {
        size.min(PANE_MAX_BYTES as u64) as usize
    } else {
        PANE_TEXT_BYTES.max(PANE_HEX_BYTES)
    }
}

/// Decodes what the pane shows from the (first) `bytes` of an entry of `size` bytes.
#[must_use]
pub fn pane(name: &str, bytes: &[u8], size: u64) -> Pane {
    if bytes.is_empty() {
        return Pane::Empty;
    }
    if (bytes.len() as u64) >= size
        && let Some(image) = decode_image(bytes)
    {
        return image;
    }
    let cut = (bytes.len() as u64) < size;
    let head = &bytes[..bytes.len().min(PANE_TEXT_BYTES)];
    if let Some((text, charset)) = decode_text(head) {
        let lines = text
            .lines()
            .map(|l| {
                let l = l.replace('\t', "    ");
                if name.to_ascii_lowercase().ends_with(".json") {
                    json_spans(&l)
                } else {
                    vec![(l, Tone::Text)]
                }
            })
            .collect();
        return Pane::Text {
            lines,
            charset,
            cut: cut || bytes.len() > head.len(),
        };
    }
    let head = &bytes[..bytes.len().min(PANE_HEX_BYTES)];
    Pane::Hex {
        lines: hex_rows(head, 16),
        cut: (head.len() as u64) < size,
    }
}

fn decode_image(bytes: &[u8]) -> Option<Pane> {
    let format = image::guess_format(bytes).ok()?;
    let name = match format {
        image::ImageFormat::Png => "PNG",
        image::ImageFormat::Jpeg => "JPEG",
        image::ImageFormat::Gif => "GIF",
        image::ImageFormat::Bmp => "BMP",
        image::ImageFormat::WebP => "WebP",
        image::ImageFormat::Ico => "ICO",
        image::ImageFormat::Tiff => "TIFF",
        _ => return None,
    };
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(512 << 20);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    let source = (img.width(), img.height());
    let img = if img.width() > PANE_IMAGE_BOX || img.height() > PANE_IMAGE_BOX {
        img.thumbnail(PANE_IMAGE_BOX, PANE_IMAGE_BOX)
    } else {
        img
    };
    let rgba = img.into_rgba8();
    Some(Pane::Image {
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
        source,
        format: name,
    })
}

/// The bytes as text: UTF-8 (a cut-off last character is fine), UTF-16 with a BOM, or the
/// legacy charset `chardetng` guesses; `None` for binary data.
fn decode_text(bytes: &[u8]) -> Option<(String, &'static str)> {
    if let Some(text) = as_text(bytes) {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        return Some((text.to_owned(), "UTF-8"));
    }
    let (encoding, text) = if let Some((enc, _)) = encoding_rs::Encoding::for_bom(bytes) {
        (enc, enc.decode_with_bom_removal(bytes).0)
    } else {
        // NUL bytes outside UTF-16 mean binary.
        if bytes.contains(&0) {
            return None;
        }
        let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
        detector.feed(bytes, false);
        let enc = detector.guess(None, chardetng::Utf8Detection::Allow);
        (enc, enc.decode_without_bom_handling(bytes).0)
    };
    let control = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\u{c}'))
        .count();
    let replaced = text.chars().filter(|&c| c == '\u{fffd}').count();
    let len = text.chars().count().max(1);
    (control * 50 <= len && replaced * 20 <= len).then(|| (text.into_owned(), encoding.name()))
}

/// `00000000  ffd8ffe1 2a9c4578 ...  ....*.Ex`, `per_row` bytes a row.
fn hex_rows(bytes: &[u8], per_row: usize) -> Vec<Line> {
    bytes
        .chunks(per_row)
        .enumerate()
        .map(|(row, chunk)| {
            let mut hex = String::with_capacity(per_row * 3);
            for (i, b) in chunk.iter().enumerate() {
                if i > 0 && i % 4 == 0 {
                    hex.push(' ');
                }
                let _ = write!(hex, "{b:02x}");
            }
            let width = per_row * 2 + per_row / 4 - 1;
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            vec![
                (format!("{:08x}  ", row * per_row), Tone::Muted),
                (format!("{hex:<width$}  "), Tone::Text),
                (ascii, Tone::Muted),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_keys_and_strings() {
        let lines = render("a.json", br#"  "name": "Site","#);
        assert_eq!(lines[0][1], ("\"name\"".to_owned(), Tone::Key));
        assert_eq!(lines[0][3], ("\"Site\"".to_owned(), Tone::Str));
    }

    #[test]
    fn pane_decodes_images_text_and_hex() {
        // A 2x1 PNG made with the png crate.
        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, 2, 1);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&[255, 0, 0, 0, 0, 255]).unwrap();
        }
        match pane("x.png", &png_bytes, png_bytes.len() as u64) {
            Pane::Image {
                width,
                height,
                rgba,
                format,
                ..
            } => {
                assert_eq!((width, height, format), (2, 1, "PNG"));
                assert_eq!(&rgba[..4], &[255, 0, 0, 255]);
            }
            other => panic!("{other:?}"),
        }
        match pane("a.txt", "héllo\nwörld".as_bytes(), 13) {
            Pane::Text {
                lines,
                charset,
                cut,
            } => {
                assert_eq!((lines.len(), charset, cut), (2, "UTF-8", false));
            }
            other => panic!("{other:?}"),
        }
        // Windows-1252 text is detected, not shown as hex.
        let latin = b"Gr\xfc\xdfe aus K\xf6ln, sch\xf6ne Gr\xfc\xdfe und noch mehr Text hier.";
        match pane("a.txt", latin, latin.len() as u64) {
            Pane::Text { lines, charset, .. } => {
                assert!(lines[0][0].0.starts_with("Grüße"), "{lines:?} {charset}");
            }
            other => panic!("{other:?}"),
        }
        match pane("a.bin", &[0, 1, 2, 0xff, 0, 0, 7], 100) {
            Pane::Hex { lines, cut } => {
                assert!(cut);
                assert_eq!(lines[0][1].0.trim_end(), "000102ff 000007");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(pane("e", &[], 0), Pane::Empty));
    }

    #[test]
    fn binary_is_hex() {
        let bytes = [0xff, 0xd8, 0xff, 0xe1, 0, 1, 2, 3, 4];
        assert!(is_binary(&bytes));
        assert!(!is_binary(b"plain text\n"));
        let lines = render("a.jpg", &bytes);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0][1].0.trim_end(), "ffd8 ffe1 0001 0203");
    }
}
