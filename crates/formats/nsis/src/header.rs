//! The decompressed NSIS header: block table, string table and the install script's
//! commands, walked (like 7-Zip's `NsisIn.cpp`) for the files the installer writes.

use std::time::SystemTime;

use baler_core::{Error, Result};
use baler_format_legacy::time;

use crate::NAME;

const CMD_SIZE: usize = 28;

// Command IDs in the NSIS 3 layout; other layouts are mapped onto it by `Header::cmd`.
const EW_NOP: u32 = 2;
const EW_SETFILEATTRIBUTES: u32 = 10;
const EW_CREATEDIR: u32 = 11;
const EW_EXTRACTFILE: u32 = 20;
const EW_ASSIGNVAR: u32 = 25;
const EW_GETDLGITEM: u32 = 35;
const EW_REGISTERDLL: u32 = 44;
const EW_FCLOSE: u32 = 54;
const EW_FOPEN: u32 = 55;
const EW_FSEEK: u32 = 58;
const EW_WRITEUNINSTALLER: u32 = 62;
const EW_SECTIONSET: u32 = 63;
const EW_GETOSINFO: u32 = 65;
const EW_RESERVEDOPCODE: u32 = 66;
const EW_FPUTWS: u32 = 68;
const EW_LOG: u32 = 70;
const EW_FINDPROC: u32 = 71;
const EW_GETFONTVERSION: u32 = 72;
const EW_GETFONTNAME: u32 = 73;
const NUM_CMDS: u32 = 74;

/// Parameters each command uses, to spot the opcode layout.
const NUM_PARAMS: [u8; NUM_CMDS as usize] = [
    0, 0, 1, 1, 0, 2, 6, 1, 0, 2, 2, 3, 3, 4, 4, 2, 4, 3, 2, 2, 6, 2, 6, 2, 2, 4, 5, 3, 6, 4, 4, 6,
    5, 6, 3, 3, 2, 4, 5, 4, 6, 3, 3, 4, 6, 6, 4, 1, 5, 4, 5, 6, 5, 5, 1, 4, 3, 4, 4, 1, 2, 3, 4, 5,
    4, 6, 2, 1, 4, 4, 2, 2, 2, 2,
];

const SHELL_STRINGS: [Option<&str>; 62] = [
    Some("DESKTOP"),
    Some("INTERNET"),
    Some("SMPROGRAMS"),
    Some("CONTROLS"),
    Some("PRINTERS"),
    Some("DOCUMENTS"),
    Some("FAVORITES"),
    Some("SMSTARTUP"),
    Some("RECENT"),
    Some("SENDTO"),
    Some("BITBUCKET"),
    Some("STARTMENU"),
    None,
    Some("MUSIC"),
    Some("VIDEOS"),
    None,
    Some("DESKTOP"),
    Some("DRIVES"),
    Some("NETWORK"),
    Some("NETHOOD"),
    Some("FONTS"),
    Some("TEMPLATES"),
    Some("STARTMENU"),
    Some("SMPROGRAMS"),
    Some("SMSTARTUP"),
    Some("DESKTOP"),
    Some("APPDATA"),
    Some("PRINTHOOD"),
    Some("LOCALAPPDATA"),
    Some("ALTSTARTUP"),
    Some("ALTSTARTUP"),
    Some("FAVORITES"),
    Some("INTERNET_CACHE"),
    Some("COOKIES"),
    Some("HISTORY"),
    Some("APPDATA"),
    Some("WINDIR"),
    Some("SYSDIR"),
    Some("PROGRAM_FILES"),
    Some("PICTURES"),
    Some("PROFILE"),
    Some("SYSTEMX86"),
    Some("PROGRAM_FILESX86"),
    Some("PROGRAM_FILES_COMMON"),
    Some("PROGRAM_FILES_COMMONX8"),
    Some("TEMPLATES"),
    Some("DOCUMENTS"),
    Some("ADMINTOOLS"),
    Some("ADMINTOOLS"),
    Some("CONNECTIONS"),
    None,
    None,
    None,
    Some("MUSIC"),
    Some("PICTURES"),
    Some("VIDEOS"),
    Some("RESOURCES"),
    Some("RESOURCES_LOCALIZED"),
    Some("COMMON_OEM_LINKS"),
    Some("CDBURN_AREA"),
    None,
    Some("COMPUTERSNEARME"),
];

const VAR_STRINGS: [&str; 12] = [
    "CMDLINE",
    "INSTDIR",
    "OUTDIR",
    "EXEDIR",
    "LANGUAGE",
    "TEMP",
    "PLUGINSDIR",
    "EXEPATH",
    "EXEFILE",
    "HWNDPARENT",
    "_CLICK",
    "_OUTDIR",
];
const NUM_INTERNAL_VARS: u32 = 20 + VAR_STRINGS.len() as u32;

const VAR_INSTDIR: i32 = 21;
const VAR_OUTDIR: i32 = 22;
const VAR_EXEDIR: i32 = 23;
const VAR_TEMP: i32 = 25;
const VAR_PLUGINSDIR: i32 = 26;
const VAR_EXEPATH: u32 = 27;
const VAR_HWNDPARENT_225: u32 = 27;
const VAR_SPEC_OUTDIR_225: u32 = 29;
const VAR_SPEC_OUTDIR: u32 = 31;

const NS_CODE_SKIP: u16 = 252;
const NS_CODE_VAR: u16 = 253;
const NS_CODE_SHELL: u16 = 254;
const NS3_CODE_SHELL: u16 = 2;
const NS3_CODE_VAR: u16 = 3;
const NS3_CODE_SKIP: u16 = 4;
const PARK_CODE_SKIP: u16 = 0xE000;
const PARK_CODE_VAR: u16 = 0xE001;
const PARK_CODE_SHELL: u16 = 0xE002;
const PARK_CODE_LANG: u16 = 0xE003;

const STRING_LIMIT: usize = 1 << 16;
const PATH_SMALL_LIMIT: usize = 60 + 260 * 4;
const PATH_BREAK_LIMIT: usize = 1 << 12;

const WIN_GENERIC_WRITE: u32 = 1 << 30;
const WIN_CREATE_ALWAYS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NsisType {
    Nsis2,
    Nsis3,
    /// Jim Park's Unicode forks of NSIS 2.46 (1: 2.46.1-, 2: 2.46.2, 3: 2.46.3+).
    Park1,
    Park2,
    Park3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItemKind {
    File,
    /// Created by `FileOpen`/`FileClose` with nothing in it.
    Empty,
    /// The uninstaller: an icon patch for the exe stub (`patch` bytes), then its data.
    Uninstaller {
        patch: u32,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub(crate) name: String,
    pub(crate) pos: u32,
    pub(crate) mtime: Option<SystemTime>,
    pub(crate) attrib: Option<u32>,
    pub(crate) kind: ItemKind,
    prefix: Option<usize>,
    raw: Vec<u16>,
}

#[derive(Debug)]
pub(crate) struct Parsed {
    pub(crate) items: Vec<Item>,
    pub(crate) nsis_type: NsisType,
    pub(crate) unicode: bool,
}

fn get16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn get32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn push_str(out: &mut Vec<u16>, s: &str) {
    out.extend(s.encode_utf16());
}

fn decode_number(c0: u16, c1: u16) -> u32 {
    u32::from(c0 & 0x7f) | (u32::from(c1 & 0x7f) << 7)
}

#[derive(Debug, Clone, Copy)]
struct Block {
    offset: u32,
    num: u32,
}

#[allow(clippy::struct_excessive_bools)]
struct Header<'a> {
    data: &'a [u8],
    strings: &'a [u8],
    num_chars: u32,
    unicode: bool,
    nsis_type: NsisType,
    is_225: bool,
    is_200: bool,
    log_cmd: bool,
    bad_cmd: Option<u32>,
}

pub(crate) fn parse(data: &[u8]) -> Result<Parsed> {
    let bad = |what: &str| Error::corrupt(NAME, what.to_owned());
    let is64 = data.len() >= 4 + 12 * 8 && (0..8).all(|k| get32(data, 4 + 12 * k + 4) == 0);
    let bho = if is64 { 12 } else { 8 };
    if data.len() < 4 + bho * 8 {
        return Err(bad("header too small"));
    }
    let block = |k: usize| -> Result<Block> {
        let p = 4 + bho * k;
        Ok(Block {
            offset: get32(data, p),
            num: get32(data, p + bho - 4),
        })
    };
    let entries = block(2)?;
    let strings = block(3)?;
    let langs = block(4)?;
    let size = data.len();
    let (str_at, lang_at, ent_at) = (
        strings.offset as usize,
        langs.offset as usize,
        entries.offset as usize,
    );
    if str_at > size || lang_at > size || ent_at > size || lang_at < str_at {
        return Err(bad("bad block table"));
    }
    let table = &data[str_at..lang_at];
    if table.len() < 2 || table[table.len() - 1] != 0 {
        return Err(bad("bad string table"));
    }
    let unicode = get16(table, 0) == 0;
    let mut num_chars = u32::try_from(table.len()).map_err(|_| bad("header too large"))?;
    if unicode {
        if table.len() % 2 != 0 || table[table.len() - 2] != 0 {
            return Err(bad("bad string table"));
        }
        num_chars /= 2;
    }
    if entries.num > 1 << 24 || entries.num as usize * CMD_SIZE > size - ent_at {
        return Err(bad("bad entry table"));
    }
    let cmds = &data[ent_at..ent_at + entries.num as usize * CMD_SIZE];
    let mut h = Header {
        data,
        strings: table,
        num_chars,
        unicode,
        nsis_type: NsisType::Nsis2,
        is_225: false,
        is_200: false,
        log_cmd: false,
        bad_cmd: None,
    };
    h.detect_type(cmds);
    let mut items = h.read_entries(cmds)?;
    sort_items(&mut items);
    let _ = h.data;
    Ok(Parsed {
        items,
        nsis_type: h.nsis_type,
        unicode,
    })
}

fn params(cmd: &[u8]) -> [u32; 6] {
    std::array::from_fn(|i| get32(cmd, 4 + 4 * i))
}

impl Header<'_> {
    fn is_park(&self) -> bool {
        self.nsis_type >= NsisType::Park1
    }

    /// One character of the string table.
    fn ch(&self, index: u32) -> u16 {
        let i = index as usize;
        if self.unicode {
            get16(self.strings, i * 2)
        } else {
            self.strings.get(i).map_or(0, |&b| u16::from(b))
        }
    }

    fn cmd(&self, raw: u32) -> u32 {
        let mut a = raw;
        if !self.is_park() {
            if !self.log_cmd || a < EW_SECTIONSET {
                return a;
            }
            if a == EW_SECTIONSET {
                return EW_LOG;
            }
            return a - 1;
        }
        if a < EW_REGISTERDLL {
            return a;
        }
        if self.nsis_type >= NsisType::Park2 {
            if a == EW_REGISTERDLL {
                return EW_GETFONTVERSION;
            }
            a -= 1;
        }
        if self.nsis_type >= NsisType::Park3 {
            if a == EW_REGISTERDLL {
                return EW_GETFONTNAME;
            }
            a -= 1;
        }
        if a >= EW_FSEEK {
            if self.unicode {
                if a == EW_FSEEK {
                    return EW_FPUTWS;
                }
                if a == EW_FSEEK + 1 {
                    return EW_FPUTWS + 1;
                }
                a -= 2;
            }
            if a >= EW_SECTIONSET && self.log_cmd {
                if a == EW_SECTIONSET {
                    return EW_LOG;
                }
                return a - 1;
            }
            if a == EW_FPUTWS {
                return EW_FINDPROC;
            }
        }
        a
    }

    fn find_bad_cmd(&mut self, cmds: &[u8]) {
        self.bad_cmd = None;
        for c in cmds.as_chunks::<CMD_SIZE>().0 {
            let id = self.cmd(get32(c, 0));
            if id >= NUM_CMDS || self.bad_cmd.is_some_and(|b| id >= b) {
                continue;
            }
            let reserved = if self.nsis_type == NsisType::Nsis3 {
                id == EW_RESERVEDOPCODE
            } else {
                id == EW_RESERVEDOPCODE || id == EW_GETOSINFO
            };
            if reserved {
                self.bad_cmd = Some(id);
                continue;
            }
            let p = params(c);
            let used = (1..=6).rev().find(|&i| p[i - 1] != 0).unwrap_or(0);
            if (id == EW_FINDPROC && used == 0) || usize::from(NUM_PARAMS[id as usize]) < used {
                self.bad_cmd = Some(id);
            }
        }
    }

    /// Tells NSIS 2, NSIS 3 and the Park forks apart by their string codes and opcodes.
    #[allow(clippy::too_many_lines)] // a direct port of 7-Zip's heuristics
    fn detect_type(&mut self, cmds: &[u8]) {
        let mut strong_park = false;
        let mut strong_nsis = false;
        if self.num_chars > 2 {
            let num = self.num_chars - 2;
            if self.unicode {
                for i in 0..num {
                    if self.ch(i) == 0
                        && self.ch(i + 1) == NS3_CODE_VAR
                        && self.ch(i + 2) & 0x8080 == 0x8080
                    {
                        self.nsis_type = NsisType::Nsis3;
                        strong_nsis = true;
                        break;
                    }
                }
                if !strong_nsis {
                    self.nsis_type = NsisType::Park1;
                    strong_park = true;
                }
            } else {
                for i in 0..num {
                    if self.ch(i) == 0
                        && self.ch(i + 1) == NS3_CODE_VAR
                        && self.ch(i + 2) & 0x80 != 0
                    {
                        self.nsis_type = NsisType::Nsis3;
                        strong_nsis = true;
                        break;
                    }
                }
            }
        }
        if self.nsis_type == NsisType::Nsis2 && !self.unicode {
            for c in cmds.as_chunks::<CMD_SIZE>().0 {
                let cmd = self.cmd(get32(c, 0));
                let p = params(c);
                if cmd == EW_GETDLGITEM {
                    if self.is_var_str(p[1], VAR_HWNDPARENT_225) {
                        self.is_225 = true;
                        if p[0] == VAR_SPEC_OUTDIR_225 {
                            self.is_200 = true;
                            break;
                        }
                    }
                } else if cmd == EW_ASSIGNVAR
                    && p[0] == VAR_SPEC_OUTDIR_225
                    && p[2] == 0
                    && p[3] == 0
                    && self.is_var_str(p[1], VAR_OUTDIR as u32)
                {
                    self.is_225 = true;
                }
            }
        }
        let mut park_detected = false;
        if !strong_nsis && !self.is_225 && !self.is_200 {
            let mut mask = 0u32;
            let inserts = if self.unicode { 4 } else { 2 };
            for c in cmds.as_chunks::<CMD_SIZE>().0 {
                let cmd = get32(c, 0);
                if !(EW_WRITEUNINSTALLER..=EW_WRITEUNINSTALLER + inserts).contains(&cmd) {
                    continue;
                }
                let p = params(c);
                if p[4] != 0 || p[5] != 0 || p[0] <= 1 || p[3] <= 1 {
                    continue;
                }
                let alt = p[3];
                if !self.is_good_string(p[0]) || !self.is_good_string(alt) {
                    continue;
                }
                let Some((VAR_INSTDIR, extra)) = self.var_index_finished(alt, u16::from(b'\\'))
                else {
                    continue;
                };
                if self.strings_equal(alt + extra, p[0]) {
                    mask |= 1 << (cmd - EW_WRITEUNINSTALLER);
                }
            }
            if mask == 1 {
                park_detected = true;
            } else if mask != 0 {
                let new = match (self.unicode, mask) {
                    (true, 0b1000) | (false, 0b10) => NsisType::Park2,
                    (true, 0b1_0000) | (false, 0b100) => NsisType::Park3,
                    _ => self.nsis_type,
                };
                if new != self.nsis_type {
                    park_detected = true;
                    self.nsis_type = new;
                }
            }
        }
        self.find_bad_cmd(cmds);
        if self.bad_cmd.is_none_or(|b| b < EW_REGISTERDLL) {
            return;
        }
        if strong_park && !park_detected && self.bad_cmd.is_some_and(|b| b < EW_SECTIONSET) {
            self.nsis_type = NsisType::Park3;
            self.log_cmd = true;
            self.find_bad_cmd(cmds);
            if self.bad_cmd.is_some_and(|b| b > 0 && b < EW_SECTIONSET) {
                self.nsis_type = NsisType::Park2;
                self.log_cmd = false;
                self.find_bad_cmd(cmds);
                if self.bad_cmd.is_some_and(|b| b > 0 && b < EW_SECTIONSET) {
                    self.nsis_type = NsisType::Park1;
                    self.find_bad_cmd(cmds);
                }
            }
        }
        if self.bad_cmd.is_some_and(|b| b >= EW_SECTIONSET) {
            self.log_cmd = !self.log_cmd;
            self.find_bad_cmd(cmds);
            if self.bad_cmd.is_some_and(|b| b >= EW_SECTIONSET) && self.log_cmd {
                self.log_cmd = false;
                self.find_bad_cmd(cmds);
            }
        }
    }

    fn is_good_string(&self, pos: u32) -> bool {
        if pos >= self.num_chars {
            return false;
        }
        pos == 0 || matches!(self.ch(pos - 1), 0 | 0x5c)
    }

    fn strings_equal(&self, a: u32, b: u32) -> bool {
        if a == b {
            return true;
        }
        if a >= self.num_chars || b >= self.num_chars {
            return false;
        }
        let (mut a, mut b) = (a, b);
        loop {
            let c = self.ch(a);
            if c != self.ch(b) {
                return false;
            }
            if c == 0 {
                return true;
            }
            a += 1;
            b += 1;
        }
    }

    fn var_index(&self, pos: u32) -> Option<i32> {
        if pos >= self.num_chars {
            return None;
        }
        let left = self.num_chars - pos;
        let code = self.ch(pos);
        let n = if self.unicode {
            if left < 6 {
                return None;
            }
            let n = self.ch(pos + 1);
            if n == 0 {
                return None;
            }
            if self.is_park() {
                if code != PARK_CODE_VAR {
                    return None;
                }
                u32::from(n & 0x7fff)
            } else {
                if code != NS3_CODE_VAR {
                    return None;
                }
                u32::from(n & 0x7f) | (u32::from((n >> 8) & 0x7f) << 7)
            }
        } else {
            if left < 4 {
                return None;
            }
            let want = if self.nsis_type == NsisType::Nsis3 {
                NS3_CODE_VAR
            } else {
                NS_CODE_VAR
            };
            let (c0, c1) = (self.ch(pos + 1), self.ch(pos + 2));
            if code != want || c0 == 0 || c1 == 0 {
                return None;
            }
            decode_number(c0, c1)
        };
        i32::try_from(n).ok()
    }

    /// The variable a string starts with and the offset just past it.
    fn var_index_offset(&self, pos: u32) -> Option<(i32, u32)> {
        let v = self.var_index(pos)?;
        Some((v, if self.unicode { 2 } else { 3 }))
    }

    /// Like `var_index_offset`, when the variable is followed by `end`.
    fn var_index_finished(&self, pos: u32, end: u16) -> Option<(i32, u32)> {
        let v = self.var_index(pos)?;
        let at = if self.unicode { 2 } else { 3 };
        (self.ch(pos + at) == end).then_some((v, at + 1))
    }

    fn is_var_str(&self, pos: u32, var: u32) -> bool {
        var <= 0x7fff
            && self
                .var_index_finished(pos, 0)
                .is_some_and(|(v, _)| v as u32 == var)
    }

    fn is_absolute_var(&self, pos: u32) -> bool {
        matches!(
            self.var_index(pos),
            Some(VAR_INSTDIR | VAR_EXEDIR | VAR_TEMP | VAR_PLUGINSDIR)
        )
    }

    fn num_internal_vars(&self) -> u32 {
        if self.is_200 {
            NUM_INTERNAL_VARS - 3
        } else if self.is_225 {
            NUM_INTERNAL_VARS - 2
        } else {
            NUM_INTERNAL_VARS
        }
    }

    fn push_var(&self, out: &mut Vec<u16>, index: u32) {
        out.push(u16::from(b'$'));
        if index < 20 {
            if index >= 10 {
                out.push(u16::from(b'R'));
            }
            push_str(out, &(index % 10).to_string());
        } else if index < self.num_internal_vars() {
            let mut i = index;
            if self.is_225 && i >= VAR_EXEPATH {
                i += 2;
            }
            push_str(out, VAR_STRINGS[(i - 20) as usize]);
        } else {
            push_str(out, &format!("_{}_", index - self.num_internal_vars()));
        }
    }

    fn push_shell(&self, out: &mut Vec<u16>, i1: u32, i2: u32) {
        if i1 & 0x80 != 0 {
            let offset = i1 & 0x3f;
            if offset >= self.num_chars {
                push_str(out, "$_ERROR_STR_");
                return;
            }
            let mut name = Vec::new();
            let mut i = offset;
            while i < self.num_chars && name.len() < 256 {
                let c = self.ch(i);
                if c == 0 {
                    break;
                }
                name.push(c);
                i += 1;
            }
            let name = String::from_utf16_lossy(&name);
            let known = match name.as_str() {
                "ProgramFilesDir" => Some("$PROGRAMFILES"),
                "CommonFilesDir" => Some("$COMMONFILES"),
                _ => None,
            };
            push_str(out, known.unwrap_or("$_ERROR_UNSUPPORTED_VALUE_REGISTRY_"));
            if i1 & 0x40 != 0 {
                push_str(out, "64");
            }
            if known.is_none() {
                out.push(u16::from(b'('));
                out.extend(name.encode_utf16().filter(|&c| c < 0x80));
                out.push(u16::from(b')'));
            }
            return;
        }
        out.push(u16::from(b'$'));
        let pick = |i: u32| SHELL_STRINGS.get(i as usize).copied().flatten();
        if let Some(s) = pick(i1).or_else(|| pick(i2)) {
            push_str(out, s);
        } else {
            push_str(out, &format!("_ERROR_UNSUPPORTED_SHELL_[{i1},{i2}]"));
        }
    }

    /// Expands the string at `pos`, rendering variables, shell folders and language
    /// strings by name.
    #[allow(clippy::too_many_lines)] // three string encodings
    fn string(&self, pos: u32) -> Result<Vec<u16>> {
        let mut out = Vec::new();
        if pos.cast_signed() >= 0 && pos >= self.num_chars {
            push_str(&mut out, "$_ERROR_STR_");
            return Ok(out);
        }
        if pos.cast_signed() < 0 {
            let id = !pos;
            push_str(&mut out, &format!("$(LSTR_{id})"));
            return Ok(out);
        }
        let mut i = pos;
        let mut next = || {
            let c = if i < self.num_chars { self.ch(i) } else { 0 };
            i = i.saturating_add(1);
            c
        };
        loop {
            if out.len() >= STRING_LIMIT {
                return Err(Error::corrupt(NAME, "string too long"));
            }
            let c = next();
            if c == 0 {
                break;
            }
            let (kind, n) = if self.unicode {
                if self.is_park() {
                    if c < 0x80 || !(PARK_CODE_SKIP..=PARK_CODE_LANG).contains(&c) {
                        out.push(c);
                        continue;
                    }
                    let n = next();
                    if n == 0 {
                        break;
                    }
                    let kind = match c {
                        PARK_CODE_SKIP => {
                            out.push(n);
                            continue;
                        }
                        PARK_CODE_SHELL => Code::Shell,
                        PARK_CODE_VAR => Code::Var,
                        _ => Code::Lang,
                    };
                    let n = if kind == Code::Shell {
                        u32::from(n)
                    } else {
                        u32::from(n & 0x7fff)
                    };
                    (kind, n)
                } else {
                    if c > NS3_CODE_SKIP {
                        out.push(c);
                        continue;
                    }
                    let n = next();
                    if n == 0 {
                        break;
                    }
                    let kind = match c {
                        NS3_CODE_SKIP => {
                            out.push(n);
                            continue;
                        }
                        NS3_CODE_SHELL => Code::Shell,
                        NS3_CODE_VAR => Code::Var,
                        _ => Code::Lang,
                    };
                    let n = if kind == Code::Shell {
                        u32::from(n)
                    } else {
                        u32::from(n & 0x7f) | (u32::from((n >> 8) & 0x7f) << 7)
                    };
                    (kind, n)
                }
            } else {
                let (skip, var, shell) = if self.nsis_type == NsisType::Nsis3 {
                    (NS3_CODE_SKIP, NS3_CODE_VAR, NS3_CODE_SHELL)
                } else {
                    (NS_CODE_SKIP, NS_CODE_VAR, NS_CODE_SHELL)
                };
                let special = if self.nsis_type == NsisType::Nsis3 {
                    c <= NS3_CODE_SKIP
                } else {
                    c >= NS_CODE_SKIP
                };
                if !special {
                    out.push(c);
                    continue;
                }
                let c0 = next();
                if c0 == 0 {
                    break;
                }
                if c == skip {
                    out.push(c0);
                    continue;
                }
                let c1 = next();
                if c1 == 0 {
                    break;
                }
                if c == shell {
                    (Code::Shell, u32::from(c0) | (u32::from(c1) << 8))
                } else if c == var {
                    (Code::Var, decode_number(c0, c1))
                } else {
                    (Code::Lang, decode_number(c0, c1))
                }
            };
            match kind {
                Code::Shell => self.push_shell(&mut out, n & 0xff, n >> 8),
                Code::Var => self.push_var(&mut out, n),
                Code::Lang => push_str(&mut out, &format!("$(LSTR_{n})")),
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_lines)] // one pass over the commands, as in 7-Zip
    fn read_entries(&self, cmds: &[u8]) -> Result<Vec<Item>> {
        let mut prefixes: Vec<Vec<u16>> = vec!["$INSTDIR".encode_utf16().collect()];
        let mut spec_outdir: Vec<u16> = Vec::new();
        let spec_outdir_var = if self.is_225 {
            VAR_SPEC_OUTDIR_225
        } else {
            VAR_SPEC_OUTDIR
        };
        let mut items: Vec<Item> = Vec::new();
        let mut dirs_stopped = false;
        let mut files_stopped = false;
        let (mut mem_dirs, mut mem_files) = (0usize, 0usize);
        let n = cmds.len() / CMD_SIZE;

        // Names the item after string `pos`, relative to the current output directory.
        let mut set_name =
            |item: &mut Item, pos: u32, prefixes: &[Vec<u16>], stopped: &mut bool| -> Result<()> {
                item.prefix = None;
                if *stopped {
                    item.raw = "[UNKNOWN_PATH_FILE]".encode_utf16().collect();
                    return Ok(());
                }
                let raw = self.string(pos)?;
                if raw.len() >= PATH_SMALL_LIMIT {
                    item.raw = "[LONG_PATH_FILE]".encode_utf16().collect();
                } else {
                    if !self.is_absolute_var(pos) && !is_absolute(&raw) {
                        item.prefix = Some(prefixes.len() - 1);
                    }
                    item.raw.clone_from(&raw);
                }
                if raw.len() >= PATH_BREAK_LIMIT {
                    *stopped = true;
                }
                mem_files += item.raw.len() * 2 + 128;
                if mem_files >= 1 << 29 {
                    *stopped = true;
                }
                Ok(())
            };

        for k in 0..n {
            let c = &cmds[k * CMD_SIZE..(k + 1) * CMD_SIZE];
            let p = params(c);
            let raw_prev = |back: usize| -> Option<&[u8]> {
                k.checked_sub(back)
                    .map(|j| &cmds[j * CMD_SIZE..(j + 1) * CMD_SIZE])
            };
            match self.cmd(get32(c, 0)) {
                EW_CREATEDIR => {
                    if p[1] == 0 || dirs_stopped {
                        continue;
                    }
                    let mut par0 = p[0];
                    let idx = self.var_index_offset(par0);
                    let var = idx.map(|(v, _)| v);
                    if let Some((v, off)) = idx
                        && (v == spec_outdir_var.cast_signed() || v == VAR_OUTDIR)
                    {
                        par0 += off;
                    }
                    let mut s = self.string(par0)?;
                    if var == Some(spec_outdir_var.cast_signed()) {
                        s.splice(0..0, spec_outdir.iter().copied());
                    } else if var == Some(VAR_OUTDIR) {
                        let last = prefixes.last().cloned().unwrap_or_default();
                        s.splice(0..0, last);
                    }
                    if s.len() >= PATH_BREAK_LIMIT {
                        dirs_stopped = true;
                    }
                    if s.len() >= PATH_SMALL_LIMIT {
                        s = "[LONG_PATH]".encode_utf16().collect();
                    }
                    mem_dirs += s.len() * 2 + 64;
                    if mem_dirs >= 1 << 25 {
                        dirs_stopped = true;
                        s = "[UNKNOWN_PATH]".encode_utf16().collect();
                    }
                    prefixes.push(s);
                }
                EW_ASSIGNVAR => {
                    if p[0] == spec_outdir_var {
                        spec_outdir.clear();
                        if self.is_var_str(p[1], VAR_OUTDIR as u32) && p[2] == 0 && p[3] == 0 {
                            spec_outdir = prefixes.last().cloned().unwrap_or_default();
                        }
                    }
                }
                EW_EXTRACTFILE => {
                    let mut item = Item {
                        name: String::new(),
                        pos: p[2],
                        mtime: filetime(p[3], p[4]),
                        attrib: None,
                        kind: ItemKind::File,
                        prefix: None,
                        raw: Vec::new(),
                    };
                    set_name(&mut item, p[1], &prefixes, &mut files_stopped)?;
                    if self.is_var_str(p[1], 10) {
                        // $R0: 7-Zip's own installers name files through InstallLib.
                        let mut back = 28;
                        if k > 1 && raw_prev(1).is_some_and(|c| get32(c, 0) == EW_NOP) {
                            back -= 2;
                        }
                        if k > back
                            && let Some(c2) = raw_prev(back)
                            && get32(c2, 0) == EW_ASSIGNVAR
                        {
                            let q = params(c2);
                            if q[0] == 14 && q[2] == 0 && q[3] == 0 {
                                set_name(&mut item, q[1], &prefixes, &mut files_stopped)?;
                            }
                        }
                    }
                    items.push(item);
                }
                EW_SETFILEATTRIBUTES => {
                    if let Some(prev) = raw_prev(1)
                        && get32(prev, 0) == EW_EXTRACTFILE
                        && p[0] == get32(prev, 8)
                        && let Some(item) = items.last_mut()
                    {
                        item.attrib = Some(p[1]);
                    }
                }
                EW_WRITEUNINSTALLER => {
                    if p[0] == 0 || !self.is_good_string(p[0]) {
                        continue;
                    }
                    if self.bad_cmd.is_some_and(|b| b <= EW_WRITEUNINSTALLER) {
                        continue;
                    }
                    let mut item = Item {
                        name: String::new(),
                        pos: p[1],
                        mtime: None,
                        attrib: None,
                        kind: ItemKind::Uninstaller { patch: p[2] },
                        prefix: None,
                        raw: Vec::new(),
                    };
                    set_name(&mut item, p[0], &prefixes, &mut files_stopped)?;
                    if p[3] != 0 && item.prefix.is_some() {
                        set_name(&mut item, p[3], &prefixes, &mut files_stopped)?;
                    }
                    item.prefix = None;
                    items.push(item);
                }
                EW_FOPEN
                    if p[2] == WIN_CREATE_ALWAYS
                        && p[1] == WIN_GENERIC_WRITE
                        && k + 1 < n
                        && get32(cmds, (k + 1) * CMD_SIZE) == EW_FCLOSE
                        && get32(cmds, (k + 1) * CMD_SIZE + 4) == p[0] =>
                {
                    let mut item = Item {
                        name: String::new(),
                        pos: 0,
                        mtime: None,
                        attrib: None,
                        kind: ItemKind::Empty,
                        prefix: None,
                        raw: Vec::new(),
                    };
                    set_name(&mut item, p[3], &prefixes, &mut files_stopped)?;
                    items.push(item);
                }
                _ => {}
            }
        }
        for item in &mut items {
            item.name = reduced_name(item, &prefixes);
            item.raw = item
                .prefix
                .and_then(|i| prefixes.get(i))
                .cloned()
                .unwrap_or_default();
        }
        Ok(items)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    Shell,
    Var,
    Lang,
}

fn is_absolute(s: &[u16]) -> bool {
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let letter = |c: u16| u8::try_from(c).is_ok_and(|b| b.is_ascii_alphabetic());
    (at(0) == u16::from(b'\\') && at(1) == u16::from(b'\\'))
        || (letter(at(0)) && at(1) == u16::from(b':'))
}

fn filetime(low: u32, high: u32) -> Option<SystemTime> {
    if high > 0x0100_0000 && high < 0xff00_0000 {
        time::filetime(u64::from(high) << 32 | u64::from(low))
    } else {
        None
    }
}

/// The item's path as 7-Zip shows it: output directory plus name, with a leading
/// `$INSTDIR\` dropped, and `/` separators.
fn reduced_name(item: &Item, prefixes: &[Vec<u16>]) -> String {
    const INSTDIR: &str = "$INSTDIR\\";
    let mut s: Vec<u16> = Vec::new();
    if let Some(prefix) = item.prefix.and_then(|i| prefixes.get(i))
        && !prefix.is_empty()
    {
        s.extend_from_slice(prefix);
        if s.last() != Some(&u16::from(b'\\')) {
            s.push(u16::from(b'\\'));
        }
    }
    if item.raw.is_empty() {
        push_str(&mut s, "file");
    } else {
        s.extend_from_slice(&item.raw);
    }
    let mut name = String::from_utf16_lossy(&s);
    if name
        .get(..INSTDIR.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(INSTDIR))
    {
        name.drain(..INSTDIR.len());
        if name.starts_with('\\') {
            name.remove(0);
        }
    }
    name.replace('\\', "/")
}

/// Orders items by data position (as 7-Zip does) and drops duplicate references.
fn sort_items(items: &mut Vec<Item>) {
    // After `read_entries`, `raw` holds each item's prefix text.
    items.sort_by(|a, b| {
        (
            a.pos,
            a.kind != ItemKind::Empty,
            a.prefix.is_some(),
            &a.raw,
            &a.name,
        )
            .cmp(&(
                b.pos,
                b.kind != ItemKind::Empty,
                b.prefix.is_some(),
                &b.raw,
                &b.name,
            ))
    });
    items.dedup_by(|b, a| a.kind != ItemKind::Empty && a.pos == b.pos && a.name == b.name);
}
