//! ACE 1.0 LZ77 and ACE 2.0 blocked (LZ77, EXE, DELTA, SOUND, PIC) decoders. The bit
//! reader and Huffman trees come from binid's `ace_content.rs` (same author, MIT OR
//! Apache-2.0), reworked to byte-swap ACE's little-endian 32-bit words once and read them
//! MSB first; the mode handling below is ported from acefile.

#![allow(clippy::all, clippy::pedantic)]

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Error(pub(crate) String);

const LZ77_MAX_CODE_WIDTH: usize = 11;
pub(crate) const LZ77_MAX_DIST_BITS: usize = 22;
const LZ77_TYPE_CODE: usize = 260 + LZ77_MAX_DIST_BITS + 1;
const LZ77_MAIN_CODES: usize = LZ77_TYPE_CODE + 1;
const LZ77_LEN_CODES: usize = 255;

struct AceBitReader {
    /// The payload with every 32-bit word byte-swapped, so bits read MSB first in order.
    bytes: Vec<u8>,
    bit: usize,
}

impl AceBitReader {
    fn new(payload: &[u8]) -> Self {
        let mut bytes = payload.to_vec();
        bytes.resize(payload.len().div_ceil(4) * 4, 0);
        for word in bytes.chunks_exact_mut(4) {
            word.reverse();
        }
        bytes.truncate(payload.len().div_ceil(4) * 4);
        Self { bytes, bit: 0 }
    }

    fn total_bits(&self) -> usize {
        self.bytes.len() * 8
    }

    fn bits_from(&self, position: usize, count: usize) -> usize {
        let mut value = 0usize;
        let mut pos = position;
        let mut left = count;
        while left > 0 {
            let byte = self.bytes.get(pos / 8).copied().unwrap_or(0);
            let avail = 8 - pos % 8;
            let take = avail.min(left);
            let chunk = (usize::from(byte) >> (avail - take)) & ((1 << take) - 1);
            value = (value << take) | chunk;
            pos += take;
            left -= take;
        }
        value
    }

    fn read(&mut self, count: usize) -> Result<usize, Error> {
        let end = self
            .bit
            .checked_add(count)
            .filter(|end| *end <= self.total_bits())
            .ok_or_else(|| Error("truncated ACE LZ77 bitstream".into()))?;
        let value = self.bits_from(self.bit, count);
        self.bit = end;
        Ok(value)
    }

    fn peek_zero_padded(&self, count: usize) -> usize {
        self.bits_from(self.bit, count)
    }
}
struct AceHuffman {
    codes: Vec<usize>,
    widths: Vec<u8>,
    max_width: usize,
}

fn ace_sort_widths_desc(keys: &mut [u8], symbols: &mut [usize], left: usize, right: usize) {
    let mut new_left = left;
    let mut new_right = right;
    let pivot = keys[right];
    loop {
        while keys[new_left] > pivot {
            new_left += 1;
        }
        while keys[new_right] < pivot {
            new_right -= 1;
        }
        if new_left <= new_right {
            keys.swap(new_left, new_right);
            symbols.swap(new_left, new_right);
            new_left += 1;
            if new_right == 0 {
                break;
            }
            new_right -= 1;
        }
        if new_left >= new_right {
            break;
        }
    }
    if left < new_right {
        if left < new_right - 1 {
            ace_sort_widths_desc(keys, symbols, left, new_right);
        } else if keys[left] < keys[new_right] {
            keys.swap(left, new_right);
            symbols.swap(left, new_right);
        }
    }
    if right > new_left {
        if new_left < right - 1 {
            ace_sort_widths_desc(keys, symbols, new_left, right);
        } else if keys[new_left] < keys[right] {
            keys.swap(new_left, right);
            symbols.swap(new_left, right);
        }
    }
}

impl AceHuffman {
    fn from_widths(mut widths: Vec<u8>, max_width: usize) -> Result<Self, Error> {
        if widths.is_empty() {
            return Err(Error("empty ACE Huffman code-width table".into()));
        }
        let mut symbols = (0..widths.len()).collect::<Vec<_>>();
        let mut sorted_widths = widths.clone();
        let last = sorted_widths.len() - 1;
        ace_sort_widths_desc(&mut sorted_widths, &mut symbols, 0, last);
        let used = sorted_widths
            .iter()
            .position(|width| *width == 0)
            .unwrap_or(sorted_widths.len());
        let mut used = used;
        if used < 2 {
            widths[symbols[0]] = 1;
            if used == 0 {
                used = 1;
            }
        }
        symbols.truncate(used);
        sorted_widths.truncate(used);
        let max_codes = 1usize << max_width;
        let mut codes = Vec::new();
        for index in (0..used).rev() {
            let width = usize::from(sorted_widths[index]);
            if width > max_width {
                return Err(Error("ACE Huffman code width exceeds bound".into()));
            }
            let repeat = 1usize << (max_width - width);
            let next_len = codes
                .len()
                .checked_add(repeat)
                .filter(|length| *length <= max_codes)
                .ok_or_else(|| Error("ACE Huffman table exceeds bound".into()))?;
            codes.resize(next_len, symbols[index]);
        }
        Ok(Self {
            codes,
            widths,
            max_width,
        })
    }

    fn read_symbol(&self, bits: &mut AceBitReader) -> Result<usize, Error> {
        let code = bits.peek_zero_padded(self.max_width);
        let symbol = *self
            .codes
            .get(code)
            .ok_or_else(|| Error("invalid ACE Huffman code".into()))?;
        let width = usize::from(
            *self
                .widths
                .get(symbol)
                .ok_or_else(|| Error("invalid ACE Huffman symbol".into()))?,
        );
        if width == 0 {
            return Err(Error("zero-width ACE Huffman code".into()));
        }
        bits.read(width)?;
        Ok(symbol)
    }
}

fn read_ace_huffman_tree(
    bits: &mut AceBitReader,
    max_width: usize,
    num_codes: usize,
) -> Result<AceHuffman, Error> {
    let mut num_widths = bits.read(9)? + 1;
    num_widths = num_widths.min(num_codes + 1);
    let lower_width = bits.read(4)?;
    let upper_width = bits.read(4)?;
    let width_num_codes = upper_width + 1;
    let mut width_widths = Vec::with_capacity(width_num_codes);
    for _ in 0..width_num_codes {
        width_widths.push(bits.read(3)? as u8);
    }
    let width_tree = AceHuffman::from_widths(width_widths, 7)?;
    let mut widths = Vec::with_capacity(num_widths);
    while widths.len() < num_widths {
        let symbol = width_tree.read_symbol(bits)?;
        if symbol < upper_width {
            widths.push(symbol as u8);
        } else {
            let run = (bits.read(4)? + 4).min(num_widths - widths.len());
            widths.resize(widths.len() + run, 0);
        }
    }
    if upper_width > 0 {
        for index in 1..widths.len() {
            widths[index] = (usize::from(widths[index]) + usize::from(widths[index - 1]))
                .rem_euclid(upper_width) as u8;
        }
    }
    for width in &mut widths {
        if *width > 0 {
            *width = width
                .checked_add(lower_width as u8)
                .ok_or_else(|| Error("ACE Huffman code width overflows".into()))?;
        }
    }
    AceHuffman::from_widths(widths, max_width)
}

fn read_pic_golomb_rice(bits: &mut AceBitReader, remainder_bits: usize) -> Result<u64, Error> {
    if remainder_bits > 31 {
        return Err(Error(
            "ACE PIC Golomb-Rice parameter exceeds decoder bound".into(),
        ));
    }
    let remainder = u64::try_from(bits.read(remainder_bits)?)
        .map_err(|_| Error("ACE PIC remainder exceeds integer bound".into()))?;
    let mut value = remainder;
    while bits.read(1)? != 0 {
        value = value
            .checked_add(1_u64 << remainder_bits)
            .ok_or_else(|| Error("ACE PIC Golomb-Rice value overflows".into()))?;
    }
    Ok(value)
}

fn read_pic_signed_error(bits: &mut AceBitReader, remainder_bits: usize) -> Result<i64, Error> {
    let value = read_pic_golomb_rice(bits, remainder_bits)?;
    if value & 1 != 0 {
        i64::try_from(value >> 1)
            .ok()
            .and_then(|magnitude| magnitude.checked_add(1))
            .and_then(i64::checked_neg)
            .ok_or_else(|| Error("ACE PIC signed error exceeds integer bound".into()))
    } else {
        i64::try_from(value >> 1)
            .map_err(|_| Error("ACE PIC signed error exceeds integer bound".into()))
    }
}

// ---------------------------------------------------------------------------------------
// ACE 1.0 LZ77 and the ACE 2.0 blocked method, ported from acefile's `LZ77`, `Sound`,
// `Pic` and `ACE.decompress_blocked` (BSD-2-Clause, Daniel Roethlisberger; see
// THIRD-PARTY-NOTICES.md). The bitstream switches between modes with a type code: plain
// LZ77, LZ77 over DELTA-reordered bytes, LZ77 with EXE call/jump targets made absolute,
// SOUND (8/16/32-bit sample predictors over Huffman codes) and PIC (a 2-D pixel predictor
// over Golomb-Rice codes). The LZ77 dictionary holds the bytes LZ77 produced before the
// DELTA/EXE transforms, plus SOUND and PIC output; it carries over between the members of a
// solid archive.

/// The LZ77 dictionary: the newest bytes, at least one window.
pub(crate) struct Dictionary {
    data: Vec<u8>,
    window: usize,
}

impl Dictionary {
    pub(crate) fn new() -> Self {
        Self {
            data: Vec::new(),
            // The longest distance the codes express.
            window: 1 << LZ77_MAX_DIST_BITS,
        }
    }

    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
        self.truncate();
    }

    fn truncate(&mut self) {
        if self.data.len() > 2 * self.window {
            let cut = self.data.len() - self.window;
            self.data.drain(..cut);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Lz77,
    Delta {
        dist: usize,
        len: usize,
    },
    Exe(u8),
    /// 0..=3: 8-bit, 16-bit, 32-bit A and B.
    Sound(u8),
    Pic,
    Unknown(usize),
}

impl Mode {
    fn read(bits: &mut AceBitReader) -> Result<Self, Error> {
        Ok(match bits.read(8)? {
            0 => Self::Lz77,
            1 => {
                let dist = bits.read(8)?;
                let len = bits.read(17)?;
                Self::Delta { dist, len }
            }
            2 => Self::Exe(bits.read(8)? as u8),
            m @ 3..=6 => Self::Sound(m as u8 - 3),
            7 => Self::Pic,
            m => Self::Unknown(m),
        })
    }
}

/// LZ77 symbol reader and distance history; reset per member.
struct Lz {
    trees: Option<(AceHuffman, AceHuffman)>,
    left: usize,
    hist: [usize; 4],
    blocked: bool,
}

impl Lz {
    fn main_symbol(&mut self, bits: &mut AceBitReader) -> Result<usize, Error> {
        if self.left == 0 {
            let main = read_ace_huffman_tree(bits, LZ77_MAX_CODE_WIDTH, LZ77_MAIN_CODES)?;
            let len = read_ace_huffman_tree(bits, LZ77_MAX_CODE_WIDTH, LZ77_LEN_CODES)?;
            self.left = bits.read(15)?;
            self.trees = Some((main, len));
        }
        self.left = self.left.saturating_sub(1);
        self.trees.as_ref().expect("read above").0.read_symbol(bits)
    }

    /// Appends up to `want` bytes (stopping early at a mode switch) to `dict`, returning
    /// how many and the mode switched to.
    fn read(
        &mut self,
        bits: &mut AceBitReader,
        dict: &mut Dictionary,
        want: usize,
    ) -> Result<(usize, Option<Mode>), Error> {
        let start = dict.data.len();
        let mut next = None;
        while dict.data.len() - start < want {
            let symbol = self.main_symbol(bits)?;
            if symbol <= 255 {
                dict.data.push(symbol as u8);
                continue;
            }
            if symbol == LZ77_TYPE_CODE {
                if !self.blocked {
                    return Err(Error(
                        "ACE 1.0 LZ77 stream contains a mode-switch code".into(),
                    ));
                }
                next = Some(Mode::read(bits)?);
                break;
            }
            if symbol > LZ77_TYPE_CODE {
                return Err(Error("ACE LZ77 symbol exceeds the defined range".into()));
            }
            let len_tree = &self.trees.as_ref().expect("read above").1;
            let (dist, len) = if symbol <= 259 {
                let len = len_tree.read_symbol(bits)?;
                let offset = symbol & 3;
                let at = 3 - offset;
                let dist = self.hist[at];
                self.hist.copy_within(at + 1.., at);
                self.hist[3] = dist;
                (dist, len + if offset > 1 { 3 } else { 2 })
            } else {
                let width = symbol - 260;
                let dist = if width < 2 {
                    width
                } else {
                    bits.read(width - 1)? + (1 << (width - 1))
                };
                let len = len_tree.read_symbol(bits)?;
                self.hist.rotate_left(1);
                self.hist[3] = dist;
                (
                    dist,
                    len + match dist {
                        0..=255 => 2,
                        256..=8191 => 3,
                        _ => 4,
                    },
                )
            };
            let dist = dist + 1;
            if dict.data.len() - start + len > want {
                return Err(Error("ACE LZ77 copy exceeds the wanted size".into()));
            }
            // Real archives reach past their nominal dictionary size (acefile keeps up to
            // eight times it); any distance the codes can express is accepted.
            if dist > dict.data.len() {
                return Err(Error(
                    "ACE LZ77 match distance precedes available history".into(),
                ));
            }
            let from = dict.data.len() - dist;
            for i in from..from + len {
                let b = dict.data[i];
                dict.data.push(b);
            }
        }
        Ok((dict.data.len() - start, next))
    }
}

/// The SOUND sample quantizer, indexed by a byte difference modulo 256.
fn sound_quantizer(v: i32) -> i32 {
    let k = v.rem_euclid(256);
    let m = if k > 128 { 256 - k } else { k };
    (32 - (m as u32).leading_zeros()) as i32
}

const SOUND_RUNLENCODES: usize = 32;
const SOUND_TYPECODE: usize = 256 + SOUND_RUNLENCODES;
const SOUND_NUMCODES: usize = 256 + SOUND_RUNLENCODES + 1;
const SOUND_MAXCODEWIDTH: usize = 10;
const SOUND_CHANNELS: [usize; 4] = [1, 2, 3, 3];
const SOUND_USE: [[usize; 4]; 4] = [[0, 0, 0, 0], [0, 1, 0, 1], [0, 1, 0, 2], [1, 0, 2, 0]];

#[derive(Default)]
struct Channel {
    pred_dif_cnt: [i32; 2],
    last_pred_dif_cnt: [i32; 2],
    rar_dif_cnt: [i32; 4],
    rar_coeff: [i32; 4],
    rar_dif: [i32; 9],
    byte_count: u32,
    last_sample: i32,
    last_delta: i32,
    adapt_model_cnt: i32,
    adapt_model_use: usize,
    get_state: u8,
    get_code: usize,
}

fn schar(v: i32) -> i32 {
    i32::from(v as i8)
}

fn uchar(v: i32) -> i32 {
    v & 0xff
}

impl Channel {
    fn predicted(&self) -> i32 {
        uchar(
            (8 * self.last_sample
                + self.rar_coeff[0] * self.rar_dif_cnt[0]
                + self.rar_coeff[1] * self.rar_dif_cnt[1]
                + self.rar_coeff[2] * self.rar_dif_cnt[2]
                + self.rar_coeff[3] * self.rar_dif_cnt[3])
                >> 3,
        )
    }

    fn predict(&self) -> i32 {
        if self.pred_dif_cnt[0] > self.pred_dif_cnt[1] {
            self.last_sample
        } else {
            self.predicted()
        }
    }

    fn adjust(&mut self, sample: i32) {
        self.byte_count = self.byte_count.wrapping_add(1);
        let pred_dif = schar(self.predicted() - sample) << 3;
        for k in 0..4 {
            self.rar_dif[2 * k] += (pred_dif - self.rar_dif_cnt[k]).abs();
            self.rar_dif[2 * k + 1] += (pred_dif + self.rar_dif_cnt[k]).abs();
        }
        self.rar_dif[8] += pred_dif.abs();
        self.last_delta = schar(sample - self.last_sample);
        self.pred_dif_cnt[0] += sound_quantizer(pred_dif >> 3);
        self.pred_dif_cnt[1] += sound_quantizer(self.last_sample - sample);
        self.last_sample = sample;
        if self.byte_count & 0x1f == 0 {
            let mut min_dif = 0xffff;
            let mut min_pos = 8;
            for i in (0..9).rev() {
                if self.rar_dif[i] <= min_dif {
                    min_dif = self.rar_dif[i];
                    min_pos = i;
                }
                self.rar_dif[i] = 0;
            }
            if min_pos != 8 {
                let i = min_pos >> 1;
                if min_pos & 1 == 0 {
                    if self.rar_coeff[i] >= -16 {
                        self.rar_coeff[i] -= 1;
                    }
                } else if self.rar_coeff[i] <= 16 {
                    self.rar_coeff[i] += 1;
                }
            }
            if self.byte_count & 0xff == 0 {
                for i in 0..2 {
                    self.pred_dif_cnt[i] -= self.last_pred_dif_cnt[i];
                    self.last_pred_dif_cnt[i] = self.pred_dif_cnt[i];
                }
            }
        }
        self.rar_dif_cnt[3] = self.rar_dif_cnt[2];
        self.rar_dif_cnt[2] = self.rar_dif_cnt[1];
        self.rar_dif_cnt[1] = self.last_delta - self.rar_dif_cnt[0];
        self.rar_dif_cnt[0] = self.last_delta;
    }
}

struct Sound {
    mode: usize,
    channels: Vec<Channel>,
    trees: Vec<AceHuffman>,
    left: usize,
}

enum Sample {
    Value(i32),
    Switch(Mode),
}

impl Sound {
    fn new(mode: u8) -> Self {
        let mode = usize::from(mode);
        Self {
            mode,
            channels: (0..SOUND_CHANNELS[mode])
                .map(|_| Channel::default())
                .collect(),
            trees: Vec::new(),
            left: 0,
        }
    }

    fn symbol(&mut self, bits: &mut AceBitReader, model: usize) -> Result<usize, Error> {
        if self.left == 0 {
            self.trees.clear();
            for _ in 0..self.channels.len() * 3 {
                self.trees.push(read_ace_huffman_tree(
                    bits,
                    SOUND_MAXCODEWIDTH,
                    SOUND_NUMCODES,
                )?);
            }
            self.left = bits.read(15)?;
        }
        self.left = self.left.saturating_sub(1);
        self.trees[model].read_symbol(bits)
    }

    fn get(&mut self, bits: &mut AceBitReader, ch: usize) -> Result<Sample, Error> {
        let c = &self.channels[ch];
        if c.get_state != 2 {
            let mut model = usize::from(c.get_state) << 1;
            if model == 0 {
                model += c.adapt_model_use;
            }
            model += 3 * ch;
            let code = self.symbol(bits, model)?;
            if code == SOUND_TYPECODE {
                return Ok(Sample::Switch(Mode::read(bits)?));
            }
            self.channels[ch].get_code = code;
        }
        let c = &mut self.channels[ch];
        let mut value = 0usize;
        if c.get_state == 0 {
            if c.get_code >= SOUND_RUNLENCODES {
                value = c.get_code - SOUND_RUNLENCODES;
                c.adapt_model_cnt = (c.adapt_model_cnt * 7 >> 3) + value as i32;
                c.adapt_model_use = usize::from(c.adapt_model_cnt > 40);
            } else {
                c.get_state = 2;
            }
        } else if c.get_state == 1 {
            value = c.get_code;
            c.get_state = 0;
        }
        if c.get_state == 2 {
            if c.get_code == 0 {
                c.get_state = 1;
            } else {
                c.get_code -= 1;
            }
            value = 0;
        }
        Ok(Sample::Value(if value & 1 != 0 {
            255 - (value >> 1) as i32
        } else {
            (value >> 1) as i32
        }))
    }

    fn read(
        &mut self,
        bits: &mut AceBitReader,
        want: usize,
        out: &mut Vec<u8>,
    ) -> Result<Option<Mode>, Error> {
        for i in 0..want & !3 {
            let ch = SOUND_USE[self.mode][i % 4];
            let value = match self.get(bits, ch)? {
                Sample::Switch(mode) => return Ok(Some(mode)),
                Sample::Value(v) => v,
            };
            let sample = uchar(value + self.channels[ch].predict());
            out.push(sample as u8);
            self.channels[ch].adjust(schar(sample));
        }
        Ok(None)
    }
}

/// PIC's difference-width table, indexed by a byte difference modulo 256.
fn pic_dif_bit_width(v: i32) -> u32 {
    let k = v.rem_euclid(256);
    let m = if k < 128 { 2 * k } else { -2 * (k - 256) - 1 };
    32 - (m as u32).leading_zeros()
}

fn pic_quantizer(value: i32) -> i32 {
    match value {
        i32::MIN..=-21 => -4,
        -20..=-7 => -3,
        -6..=-3 => -2,
        -2..=-1 => -1,
        0 => 0,
        1..=2 => 1,
        3..=6 => 2,
        7..=20 => 3,
        _ => 4,
    }
}

#[derive(Clone, Copy)]
struct ErrContext {
    used: u32,
    predictor: usize,
    average: u32,
    errors: [u32; 4],
}

const PIC_CONTEXTS: usize = 365;
/// Widest PIC row accepted.
const PIC_MAX_WIDTH: u64 = 1 << 20;

impl Default for ErrContext {
    fn default() -> Self {
        Self {
            used: 0,
            predictor: 0,
            average: 4,
            errors: [0; 4],
        }
    }
}

/// One plane's pixel decoder: 0 is plain, 1 and 2 predict from the previous plane.
struct Pixels {
    kind: usize,
    a: i32,
    b: i32,
    c: i32,
    d: i32,
    x: i32,
}

impl Pixels {
    fn new(kind: usize) -> Self {
        let v = if kind == 0 { 0 } else { 128 };
        Self {
            kind,
            a: v,
            b: v,
            c: v,
            d: 0,
            x: v,
        }
    }

    fn set_d(&mut self, this_d: i32, ref_d: i32) {
        self.d = match self.kind {
            0 => this_d,
            1 => uchar(128 + this_d - ref_d),
            _ => uchar(128 + this_d - (ref_d * 11 >> 4)),
        };
    }

    fn produce(&self, ref_x: i32) -> i32 {
        match self.kind {
            0 => self.x,
            1 => uchar(self.x + ref_x - 128),
            _ => uchar(self.x + (ref_x * 11 >> 4) - 128),
        }
    }

    fn shift(&mut self) {
        self.c = self.a;
        self.a = self.d;
        self.b = self.x;
    }

    fn context(&self) -> usize {
        (81 * pic_quantizer(self.d - self.a)
            + 9 * pic_quantizer(self.a - self.c)
            + pic_quantizer(self.c - self.b))
        .unsigned_abs() as usize
    }

    fn predict(&self, p: usize) -> i32 {
        match p {
            0 => self.a,
            1 => self.b,
            2 => (self.a + self.b) >> 1,
            _ => uchar(self.a + self.b - self.c),
        }
    }

    fn update_x(&mut self, bits: &mut AceBitReader, ctx: &mut ErrContext) -> Result<(), Error> {
        ctx.used += 1;
        let r = ctx.average / ctx.used;
        let r_bits = (32 - r.leading_zeros()) as usize;
        let epsilon = read_pic_signed_error(bits, r_bits)?;
        let epsilon = i32::try_from(epsilon.clamp(-(1 << 30), 1 << 30)).expect("clamped");
        self.x = uchar(self.predict(ctx.predictor) + epsilon);
        ctx.average = ctx.average.saturating_add(epsilon.unsigned_abs());
        if ctx.used == 128 {
            ctx.used >>= 1;
            ctx.average >>= 1;
        }
        let mut best = 0;
        for i in 0..4 {
            ctx.errors[i] += pic_dif_bit_width(self.x - self.predict(i));
            if i == 0 || ctx.errors[i] < ctx.errors[best] {
                best = i;
            }
        }
        ctx.predictor = best;
        if ctx.errors.iter().any(|&e| e > 0x7f) {
            for e in &mut ctx.errors {
                *e >>= 1;
            }
        }
        Ok(())
    }
}

struct Pic {
    width: usize,
    planes: usize,
    plane0: Vec<ErrContext>,
    plane1: Vec<ErrContext>,
    prev: Vec<i32>,
    leftover: Vec<u8>,
}

impl Pic {
    fn new(bits: &mut AceBitReader) -> Result<Self, Error> {
        let width = read_pic_golomb_rice(bits, 12)?;
        let planes = read_pic_golomb_rice(bits, 2)?;
        if width > PIC_MAX_WIDTH || planes > width.max(1) {
            return Err(Error("ACE PIC dimensions exceed decoder bound".into()));
        }
        let (width, planes) = (width as usize, planes as usize);
        Ok(Self {
            width,
            planes,
            plane0: vec![ErrContext::default(); PIC_CONTEXTS],
            plane1: vec![ErrContext::default(); PIC_CONTEXTS],
            prev: vec![0; width + planes],
            leftover: Vec::new(),
        })
    }

    fn row(&mut self, bits: &mut AceBitReader) -> Result<Vec<u8>, Error> {
        let len = self.width + self.planes;
        let mut row = vec![0i32; len];
        let at = |v: &[i32], i: isize| -> i32 {
            v[usize::try_from(i).unwrap_or_else(|_| (len as isize + i) as usize)]
        };
        for plane in 0..self.planes {
            let (model, mut dec) = if plane == 0 {
                (&mut self.plane0, Pixels::new(0))
            } else {
                let kind = bits.read(2)?;
                if kind > 2 {
                    return Err(Error("unknown ACE PIC pixel decoder".into()));
                }
                (&mut self.plane1, Pixels::new(kind))
            };
            dec.set_d(self.prev[plane], at(&self.prev, plane as isize - 1));
            let mut col = plane;
            while col < self.width {
                dec.shift();
                dec.set_d(
                    self.prev[col + self.planes],
                    self.prev[col + self.planes - 1],
                );
                let ctx = &mut model[dec.context()];
                dec.update_x(bits, ctx)?;
                row[col] = dec.produce(at(&row, col as isize - 1));
                col += self.planes;
            }
        }
        let out = row[..self.width].iter().map(|&v| v as u8).collect();
        self.prev = row;
        Ok(out)
    }

    fn read(
        &mut self,
        bits: &mut AceBitReader,
        want: usize,
        out: &mut Vec<u8>,
    ) -> Result<Option<Mode>, Error> {
        let start = out.len();
        out.append(&mut self.leftover);
        while out.len() - start < want {
            if bits.read(1)? == 0 {
                return Ok(Some(Mode::read(bits)?));
            }
            let data = self.row(bits)?;
            let n = (want - (out.len() - start)).min(data.len());
            out.extend_from_slice(&data[..n]);
            self.leftover = data[n..].to_vec();
        }
        Ok(None)
    }
}

/// Undoes the EXE transform on `chunk` (at `produced` in the member) as acefile does; the
/// bytes from an unfinished call or jump at the end are returned for the next block.
fn undo_exe(chunk: &mut Vec<u8>, produced: usize, exe_mode: u8) -> Vec<u8> {
    let n = chunk.len();
    let mut i = 0;
    while i < n {
        if i + 4 >= n {
            break;
        }
        let pos = produced.wrapping_add(i);
        match chunk[i] {
            0xe8 if exe_mode != 0 => {
                let v =
                    u32::from_le_bytes([chunk[i + 1], chunk[i + 2], chunk[i + 3], chunk[i + 4]]);
                chunk[i + 1..i + 5].copy_from_slice(&v.wrapping_sub(pos as u32).to_le_bytes());
                i += 5;
            }
            0xe8 | 0xe9 => {
                let v = u16::from_le_bytes([chunk[i + 1], chunk[i + 2]]);
                chunk[i + 1..i + 3].copy_from_slice(&v.wrapping_sub(pos as u16).to_le_bytes());
                i += 3;
            }
            _ => i += 1,
        }
    }
    // acefile looks for a call or jump opcode after the position the loop stopped at.
    let tail = (i + 1..n).find(|&j| matches!(chunk[j], 0xe8 | 0xe9));
    match tail {
        Some(j) => chunk.split_off(j),
        None => Vec::new(),
    }
}

/// Decodes one member (ACE 1.0 LZ77, or ACE 2.0 blocked when `blocked`) of `size`
/// bytes, continuing the solid dictionary `dict` (pass a fresh one for a non-solid member).
pub(crate) fn decode_member(
    payload: &[u8],
    size: u64,
    blocked: bool,
    dict: &mut Dictionary,
) -> Result<Vec<u8>, Error> {
    let expected = usize::try_from(size)
        .map_err(|_| Error("ACE logical size exceeds addressable memory".into()))?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(expected)
        .map_err(|_| Error("ACE output does not fit available memory".into()))?;
    if expected == 0 {
        return Ok(output);
    }
    let mut bits = AceBitReader::new(payload);
    let mut lz = Lz {
        trees: None,
        left: 0,
        hist: [0; 4],
        blocked,
    };
    let mut sound: Option<Sound> = None;
    let mut pic: Option<Pic> = None;
    let mut exe_leftover: Vec<u8> = Vec::new();
    let mut last_delta = 0u8;
    let mut mode = Mode::Lz77;
    let mut next: Option<Mode> = None;
    // Every block consumes input bits; this bounds hostile streams that do not.
    let mut stalls = 0usize;
    while output.len() < expected {
        if let Some(nm) = next.take() {
            if std::mem::discriminant(&mode) != std::mem::discriminant(&nm)
                || matches!((mode, nm), (Mode::Sound(a), Mode::Sound(b)) if a != b)
            {
                match nm {
                    Mode::Sound(m) => sound = Some(Sound::new(m)),
                    Mode::Pic => pic = Some(Pic::new(&mut bits)?),
                    _ => {}
                }
            }
            mode = nm;
        }
        let produced = output.len();
        let mut chunk: Vec<u8> = Vec::new();
        match mode {
            Mode::Delta { dist, len } => {
                let mut delta: Vec<u8> = Vec::new();
                while delta.len() < len {
                    let start = dict.data.len();
                    let (n, nm) = lz.read(&mut bits, dict, len - delta.len())?;
                    delta.extend_from_slice(&dict.data[start..start + n]);
                    dict.truncate();
                    if let Some(nm) = nm {
                        if next.is_some() {
                            return Err(Error("ACE DELTA block clobbers a mode switch".into()));
                        }
                        next = Some(nm);
                        if delta.is_empty() {
                            break;
                        }
                    }
                }
                if !delta.is_empty() {
                    for b in &mut delta {
                        *b = b.wrapping_add(last_delta);
                        last_delta = *b;
                    }
                    if dist == 0 || len % dist != 0 || delta.len() != len {
                        return Err(Error("ACE DELTA block does not divide into planes".into()));
                    }
                    let plane = len / dist;
                    chunk.reserve(len);
                    for pos in 0..plane {
                        for p in (0..len).step_by(plane) {
                            chunk.push(delta[p + pos]);
                        }
                    }
                }
            }
            Mode::Lz77 | Mode::Exe(_) => {
                chunk.append(&mut exe_leftover);
                let want = expected
                    .checked_sub(produced + chunk.len())
                    .ok_or_else(|| Error("ACE output exceeds its declared size".into()))?;
                if want > 0 {
                    let start = dict.data.len();
                    let (n, nm) = lz.read(&mut bits, dict, want)?;
                    chunk.extend_from_slice(&dict.data[start..start + n]);
                    dict.truncate();
                    next = nm;
                }
                if let Mode::Exe(exe_mode) = mode {
                    exe_leftover = undo_exe(&mut chunk, produced, exe_mode);
                    if want == 0 {
                        // The member ends inside an unfinished call or jump.
                        chunk.append(&mut exe_leftover);
                    }
                }
            }
            Mode::Sound(_) => {
                let s = sound.as_mut().expect("set on switching");
                next = s.read(&mut bits, expected - produced, &mut chunk)?;
                dict.extend(&chunk);
            }
            Mode::Pic => {
                let p = pic.as_mut().expect("set on switching");
                next = p.read(&mut bits, expected - produced, &mut chunk)?;
                dict.extend(&chunk);
            }
            Mode::Unknown(m) => {
                return Err(Error(format!("ACE 2.0 stream uses unknown mode {m}")));
            }
        }
        if chunk.is_empty() && next.is_none() {
            stalls += 1;
            if stalls > 4 {
                return Err(Error("ACE stream makes no progress".into()));
            }
        } else {
            stalls = 0;
        }
        output.extend_from_slice(&chunk);
        if output.len() > expected {
            return Err(Error("ACE output exceeds its declared size".into()));
        }
    }
    Ok(output)
}
