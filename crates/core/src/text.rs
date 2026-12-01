//! Names stored without a declared character set: zips without the UTF-8 flag, RAR 1.x–4,
//! LHA, ARJ and tar written under legacy locales. [`detect`] guesses one charset per archive
//! from all of its names (valid UTF-8 first, then `chardetng`'s statistics checked against the
//! DOS code pages those tools really used); [`Charset`] decodes, and names the override a user
//! can pick instead.

use std::{borrow::Cow, fmt};

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::Encoding;

/// A character set for stored names. Cheap to copy; compare with `==`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Charset(Inner);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Inner {
    Utf8,
    /// A DOS code page, as its upper half (the lower half is ASCII).
    Dos(&'static DosPage),
    Web(&'static Encoding),
}

#[derive(PartialEq, Eq, Hash)]
struct DosPage {
    name: &'static str,
    high: &'static str,
}

static CP437: DosPage = DosPage {
    name: "CP437",
    high: "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}",
};
static CP850: DosPage = DosPage {
    name: "CP850",
    high: "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}",
};
static CP852: DosPage = DosPage {
    name: "CP852",
    high: "ÇüéâäůćçłëŐőîŹÄĆÉĹĺôöĽľŚśÖÜŤťŁ×čáíóúĄąŽžĘę¬źČş«»░▒▓│┤ÁÂĚŞ╣║╗╝Żż┐└┴┬├─┼Ăă╚╔╩╦╠═╬¤đĐĎËďŇÍÎě┘┌█▄ŢŮ▀ÓßÔŃńňŠšŔÚŕŰýÝţ´\u{ad}˝˛ˇ˘§÷¸°¨˙űŘř■\u{a0}",
};

/// The charsets offered for overriding detection, most common first.
static COMMON: [Charset; 21] = [
    Charset::UTF8,
    Charset::CP437,
    Charset(Inner::Dos(&CP850)),
    Charset(Inner::Dos(&CP852)),
    Charset(Inner::Web(&encoding_rs::IBM866_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1250_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1251_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1252_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1253_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1254_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1255_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1256_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_1257_INIT)),
    Charset(Inner::Web(&encoding_rs::WINDOWS_874_INIT)),
    Charset(Inner::Web(&encoding_rs::KOI8_R_INIT)),
    Charset(Inner::Web(&encoding_rs::SHIFT_JIS_INIT)),
    Charset(Inner::Web(&encoding_rs::EUC_JP_INIT)),
    Charset(Inner::Web(&encoding_rs::GBK_INIT)),
    Charset(Inner::Web(&encoding_rs::GB18030_INIT)),
    Charset(Inner::Web(&encoding_rs::BIG5_INIT)),
    Charset(Inner::Web(&encoding_rs::EUC_KR_INIT)),
];

impl Charset {
    pub const UTF8: Self = Self(Inner::Utf8);
    /// The original IBM PC code page: what DOS and Windows (in western locales) write in
    /// zips without the UTF-8 flag.
    pub const CP437: Self = Self(Inner::Dos(&CP437));

    /// The charsets a user is likely to want, most common first (for a picker).
    #[must_use]
    pub fn common() -> &'static [Self] {
        &COMMON
    }

    /// Looks a charset up by name: `cp437`, `850`, `shift_jis`/`sjis`/`cp932`,
    /// `gbk`/`cp936`, `big5`/`cp950`, `euc-kr`/`cp949`, `cp866`, `windows-1252`/`cp1252`, and
    /// every WHATWG label (`latin1`, `koi8-r`, ...).
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        let label = label.trim().to_ascii_lowercase();
        let code = label
            .strip_prefix("cp")
            .or_else(|| label.strip_prefix("ibm"))
            .or_else(|| label.strip_prefix("dos"))
            .unwrap_or(&label);
        let web = |e: &'static Encoding| Some(Self(Inner::Web(e)));
        match code {
            "utf-8" | "utf8" | "65001" => return Some(Self::UTF8),
            "437" | "oem" => return Some(Self::CP437),
            "850" => return Some(Self(Inner::Dos(&CP850))),
            "852" => return Some(Self(Inner::Dos(&CP852))),
            "866" => return web(encoding_rs::IBM866),
            "932" | "sjis" | "shift-jis" => return web(encoding_rs::SHIFT_JIS),
            "936" | "gb2312" => return web(encoding_rs::GBK),
            "949" | "uhc" => return web(encoding_rs::EUC_KR),
            "950" => return web(encoding_rs::BIG5),
            "874" => return web(encoding_rs::WINDOWS_874),
            _ => {}
        }
        if let Some(n) = code.strip_prefix("125").filter(|n| n.len() == 1) {
            return Encoding::for_label(format!("windows-125{n}").as_bytes()).and_then(web);
        }
        Encoding::for_label(label.as_bytes())
            .filter(|e| *e != encoding_rs::REPLACEMENT && *e != encoding_rs::UTF_16LE)
            .and_then(|e| {
                if e == encoding_rs::UTF_8 {
                    Some(Self::UTF8)
                } else {
                    web(e)
                }
            })
    }

    /// The display name, e.g. `CP437`, `Shift_JIS`, `GBK`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self.0 {
            Inner::Utf8 => "UTF-8",
            Inner::Dos(page) => page.name,
            Inner::Web(e) if e == encoding_rs::GBK => "GBK",
            Inner::Web(e) => e.name(),
        }
    }

    /// Decodes `bytes`; undecodable bytes become U+FFFD.
    #[must_use]
    pub fn decode(self, bytes: &[u8]) -> Cow<'_, str> {
        match self.0 {
            Inner::Utf8 => String::from_utf8_lossy(bytes),
            _ if bytes.is_ascii() => Cow::Borrowed(std::str::from_utf8(bytes).unwrap_or_default()),
            Inner::Dos(page) => Cow::Owned(
                bytes
                    .iter()
                    .map(|&b| match b.checked_sub(0x80) {
                        Some(i) => page.high.chars().nth(usize::from(i)).unwrap_or('\u{fffd}'),
                        None => char::from(b),
                    })
                    .collect(),
            ),
            Inner::Web(e) => e.decode_without_bom_handling(bytes).0,
        }
    }

    /// Encodes `text`, or `None` if some character has no encoding here.
    #[must_use]
    pub fn encode(self, text: &str) -> Option<Vec<u8>> {
        match self.0 {
            Inner::Utf8 => Some(text.as_bytes().to_vec()),
            _ if text.is_ascii() => Some(text.as_bytes().to_vec()),
            Inner::Dos(page) => text
                .chars()
                .map(|c| match u8::try_from(u32::from(c)) {
                    Ok(b) if b.is_ascii() => Some(b),
                    _ => page
                        .high
                        .chars()
                        .position(|h| h == c)
                        .map(|i| 0x80 + i as u8),
                })
                .collect(),
            Inner::Web(e) => {
                let (bytes, _, errors) = e.encode(text);
                (!errors).then(|| bytes.into_owned())
            }
        }
    }

    /// Whether `bytes` decode without errors (DOS pages decode everything).
    fn decodes(self, bytes: &[u8]) -> bool {
        match self.0 {
            Inner::Utf8 => std::str::from_utf8(bytes).is_ok(),
            Inner::Dos(_) => true,
            Inner::Web(e) => !e.decode_without_bom_handling(bytes).1,
        }
    }

    fn is_multibyte(self) -> bool {
        matches!(self.0, Inner::Web(e) if !e.is_single_byte())
    }
}

impl fmt::Debug for Charset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for Charset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What wrote the names, which decides between OEM (DOS) and ANSI/locale code pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// DOS, Windows, OS/2: OEM code pages (CP437, CP850, CP866, Shift-JIS, GBK, ...).
    Dos,
    /// Unix and everything else: locale charsets (Latin-1, EUC-JP, ...).
    Other,
}

/// Guesses the charset of a set of names stored without one. `None` when every name is
/// ASCII (any choice decodes them the same).
pub fn detect<'a>(names: impl IntoIterator<Item = &'a [u8]>, origin: Origin) -> Option<Charset> {
    let names: Vec<&[u8]> = names.into_iter().filter(|n| !n.is_ascii()).collect();
    if names.is_empty() {
        return None;
    }
    if names.iter().all(|n| std::str::from_utf8(n).is_ok()) {
        return Some(Charset::UTF8);
    }
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    for name in &names {
        detector.feed(name, false);
        detector.feed(b"\n", false);
    }
    detector.feed(b"", true);
    let guess = Charset(Inner::Web(detector.guess(None, Utf8Detection::Deny)));
    let latin1 = Charset(Inner::Web(encoding_rs::WINDOWS_1252));
    let candidates: &[Charset] = match origin {
        Origin::Dos => &[
            Charset::CP437,
            guess,
            Charset(Inner::Dos(&CP850)),
            Charset(Inner::Web(encoding_rs::IBM866)),
            Charset(Inner::Dos(&CP852)),
            latin1,
        ],
        Origin::Other => &[guess, latin1],
    };
    let mut best = (candidates[0], i64::MIN);
    for &charset in candidates {
        if charset.is_multibyte() && !names.iter().all(|n| charset.decodes(n)) {
            continue;
        }
        let score: i64 = names.iter().map(|n| plausibility(&charset.decode(n))).sum();
        if score > best.1 {
            best = (charset, score);
        }
    }
    Some(best.0)
}

/// Decodes one name on its own: UTF-8 when valid, else the best guess for it alone (weaker
/// than [`detect`] over a whole archive).
#[must_use]
pub fn decode_guess(bytes: &[u8], origin: Origin) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => detect([bytes], origin)
            .unwrap_or(Charset::UTF8)
            .decode(bytes),
    }
}

/// How much a decoded name looks like text: letters score, symbols, controls and mixed
/// scripts cost. CJK characters stand for two bytes, so they count double.
fn plausibility(text: &str) -> i64 {
    #[derive(PartialEq, Clone, Copy)]
    enum Script {
        Latin,
        Greek,
        Cyrillic,
        Cjk,
        Other,
    }
    let mut score = 0;
    let mut scripts = [0i64; 5];
    let mut prev: Option<char> = None;
    for c in text.chars() {
        if c.is_ascii() {
            prev = Some(c);
            continue;
        }
        let script = match u32::from(c) {
            0x00c0..=0x024f => Script::Latin,
            0x0370..=0x03ff => Script::Greek,
            0x0400..=0x04ff => Script::Cyrillic,
            0x1100..=0x11ff
            | 0x3040..=0x30ff
            | 0x3400..=0x4dbf
            | 0x4e00..=0x9fff
            | 0xac00..=0xd7af
            | 0xf900..=0xfaff
            | 0xff66..=0xff9f => Script::Cjk,
            _ => Script::Other,
        };
        score += if c == '\u{fffd}' {
            -20
        } else if c.is_control() {
            -5
        } else if script == Script::Cjk {
            2
        } else if c.is_alphabetic() {
            // An accented capital right after a lowercase letter is rare in real names.
            i64::from(!(c.is_uppercase() && prev.is_some_and(char::is_lowercase)))
        } else {
            -1
        };
        if c.is_alphabetic() {
            scripts[script as usize] += 1;
        }
        prev = Some(c);
    }
    let total: i64 = scripts.iter().sum();
    let main = scripts.iter().copied().max().unwrap_or(0);
    score - 2 * (total - main)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(text: &str, label: &str) -> Vec<u8> {
        let e = Encoding::for_label(label.as_bytes()).unwrap();
        let (bytes, _, errors) = e.encode(text);
        assert!(!errors);
        bytes.into_owned()
    }

    fn cp437(text: &str) -> Vec<u8> {
        text.chars()
            .map(|c| {
                u8::try_from(u32::from(c))
                    .ok()
                    .filter(u8::is_ascii)
                    .unwrap_or_else(|| {
                        0x80 + CP437.high.chars().position(|h| h == c).unwrap() as u8
                    })
            })
            .collect()
    }

    #[test]
    fn dos_tables_are_complete() {
        for page in [&CP437, &CP850, &CP852] {
            assert_eq!(page.high.chars().count(), 128, "{}", page.name);
        }
        assert_eq!(Charset::CP437.decode(&[0x81, 0xe1]), "üß");
        assert_eq!(Charset::CP437.encode("üß").unwrap(), [0x81, 0xe1]);
        assert_eq!(Charset::CP437.encode("€"), None);
    }

    #[test]
    fn labels() {
        assert_eq!(Charset::from_label("cp437"), Some(Charset::CP437));
        assert_eq!(Charset::from_label("IBM437"), Some(Charset::CP437));
        assert_eq!(Charset::from_label("sjis").unwrap().name(), "Shift_JIS");
        assert_eq!(Charset::from_label("cp936").unwrap().name(), "GBK");
        assert_eq!(Charset::from_label("1251").unwrap().name(), "windows-1251");
        assert_eq!(
            Charset::from_label("latin1").unwrap().name(),
            "windows-1252"
        );
        assert_eq!(Charset::from_label("utf8"), Some(Charset::UTF8));
        assert_eq!(Charset::from_label("nonsense"), None);
        for c in Charset::common() {
            assert_eq!(Charset::from_label(c.name()), Some(*c), "{c}");
        }
    }

    #[test]
    fn detects_per_archive() {
        let check = |names: &[Vec<u8>], origin, want: &str| {
            let got = detect(names.iter().map(Vec::as_slice), origin).unwrap();
            assert_eq!(got.name(), want, "{names:?}");
        };
        let ascii = [b"plain.txt".to_vec()];
        assert_eq!(detect(ascii.iter().map(Vec::as_slice), Origin::Dos), None);
        check(
            &[cp437("Grüße.txt"), cp437("Ärger/Öl.doc")],
            Origin::Dos,
            "CP437",
        );
        check(&[cp437("café/naïve résumé.txt")], Origin::Dos, "CP437");
        check(
            &[
                encode("日本語のファイル.txt", "shift_jis"),
                encode("テスト/資料.doc", "shift_jis"),
            ],
            Origin::Dos,
            "Shift_JIS",
        );
        check(
            &[
                encode("中文文件名.txt", "gbk"),
                encode("测试目录/报告.doc", "gbk"),
            ],
            Origin::Dos,
            "GBK",
        );
        check(
            &[
                encode("한국어 파일.txt", "euc-kr"),
                encode("문서/보고서.hwp", "euc-kr"),
            ],
            Origin::Dos,
            "EUC-KR",
        );
        check(
            &[
                encode("繁體中文檔案.txt", "big5"),
                encode("測試資料夾/報告.doc", "big5"),
            ],
            Origin::Dos,
            "Big5",
        );
        check(
            &[
                encode("Привет мир.txt", "ibm866"),
                encode("Документы/отчёт.doc", "ibm866"),
            ],
            Origin::Dos,
            "IBM866",
        );
        check(
            &[encode("café crème.txt", "windows-1252")],
            Origin::Other,
            "windows-1252",
        );
        check(&["ünïcode.txt".as_bytes().to_vec()], Origin::Dos, "UTF-8");
    }
}
