//! ZPAQ blocks: header parsing, segment framing, the arithmetic decoder and the
//! postprocessor, following libzpaq's `Decompresser`, `Decoder` and `PostProcessor`.

use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

use baler_core::{Error, Result, io::BlobReader};

use crate::{
    NAME,
    model::{self, Predictor, comp_size},
    vm::Vm,
};

/// Refuse blocks whose model needs more memory than this (libzpaq's estimate).
pub(crate) const MAX_MEMORY: u64 = 1 << 31;
/// Longest segment filename or comment accepted.
const MAX_NAME: usize = 1 << 16;
/// The 13-byte locator tag that precedes each block of a level 2 archive.
pub(crate) const TAG: [u8; 13] = [
    0x37, 0x6b, 0x53, 0x74, 0xa0, 0x31, 0x83, 0xd3, 0x8c, 0xb2, 0x28, 0xb0, 0xd3,
];

pub(crate) fn bad(what: &str) -> Error {
    Error::corrupt(NAME, what)
}

/// Buffered, position-tracking byte input.
pub(crate) struct Input {
    r: BufReader<BlobReader>,
    pos: u64,
}

impl Input {
    pub(crate) fn new(src: &BlobReader, at: u64) -> Result<Self> {
        let mut r = src.clone();
        r.seek(SeekFrom::Start(at))?;
        Ok(Self {
            r: BufReader::with_capacity(1 << 16, r),
            pos: at,
        })
    }

    pub(crate) fn pos(&self) -> u64 {
        self.pos
    }

    pub(crate) fn get(&mut self) -> Result<Option<u8>> {
        let buf = self.r.fill_buf()?;
        let Some(&b) = buf.first() else {
            return Ok(None);
        };
        self.r.consume(1);
        self.pos += 1;
        Ok(Some(b))
    }

    pub(crate) fn byte(&mut self) -> Result<u8> {
        self.get()?.ok_or_else(|| bad("unexpected end of archive"))
    }

    pub(crate) fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        self.r
            .read_exact(buf)
            .map_err(|_| bad("unexpected end of archive"))?;
        self.pos += buf.len() as u64;
        Ok(())
    }

    /// Advances to the next block: past an optional locator tag to just after `zPQ`.
    /// Returns the offset where the block (its tag, if any) starts.
    pub(crate) fn find_block(&mut self, limit: u64) -> Result<Option<u64>> {
        // Search a window for TAG followed by "zPQ", or a bare "zPQ" right here.
        let mut window: Vec<u8> = Vec::with_capacity(16);
        let start = self.pos;
        loop {
            if self.pos - start >= limit {
                return Ok(None);
            }
            let Some(b) = self.get()? else {
                return Ok(None);
            };
            window.push(b);
            if window.len() > 16 {
                window.remove(0);
            }
            if window.len() == 16 && window[..13] == TAG && &window[13..] == b"zPQ" {
                return Ok(Some(self.pos - 16));
            }
            if self.pos - start == 3 && window == b"zPQ" {
                return Ok(Some(start));
            }
        }
    }
}

/// A block header: the model (COMP), the context program (HCOMP) and the sizes.
#[derive(Debug, Clone)]
pub(crate) struct Header {
    #[allow(dead_code)] // informational
    pub(crate) level: u8,
    pub(crate) hh: u8,
    pub(crate) hm: u8,
    pub(crate) ph: u8,
    pub(crate) pm: u8,
    pub(crate) n: usize,
    pub(crate) comps: Vec<u8>,
    /// HCOMP, ending in its terminating 0.
    pub(crate) hcomp: Vec<u8>,
}

fn pow2(bits: u8) -> u64 {
    1u64.checked_shl(u32::from(bits)).unwrap_or(u64::MAX)
}

impl Header {
    /// Reads the header that follows `zPQ`.
    pub(crate) fn read(input: &mut Input) -> Result<Self> {
        let level = input.byte()?;
        if level != 1 && level != 2 {
            return Err(Error::Unsupported(format!("ZPAQ level {level} blocks")));
        }
        if input.byte()? != 1 {
            return Err(Error::Unsupported("ZPAQL type other than 1".into()));
        }
        let mut size = [0u8; 2];
        input.read_exact(&mut size)?;
        let hsize = usize::from(u16::from_le_bytes(size));
        if hsize < 7 {
            return Err(bad("block header too short"));
        }
        let mut b = vec![0u8; hsize];
        input.read_exact(&mut b)?;
        let n = usize::from(b[4]);
        let mut at = 5;
        for _ in 0..n {
            let len = comp_size(b[at]);
            if len == 0 {
                return Err(bad("unknown model component type"));
            }
            if at + len >= hsize {
                return Err(bad("model overflows the block header"));
            }
            at += len;
        }
        if b[at] != 0 || b[hsize - 1] != 0 || at + 1 >= hsize {
            return Err(bad("malformed block header"));
        }
        let h = Self {
            level,
            hh: b[0],
            hm: b[1],
            ph: b[2],
            pm: b[3],
            n,
            comps: b[5..at].to_vec(),
            hcomp: b[at + 1..].to_vec(),
        };
        if level == 1 && n == 0 {
            return Err(bad("ZPAQ level 1 requires at least 1 component"));
        }
        h.validate()?;
        Ok(h)
    }

    /// libzpaq's checks from `Predictor::init`, plus a memory cap.
    fn validate(&self) -> Result<()> {
        let mut mem: u64 = [self.hh, self.ph]
            .iter()
            .map(|&x| pow2(x).saturating_mul(4))
            .chain([pow2(self.hm), pow2(self.pm)])
            .fold(0, u64::saturating_add);
        if self.hh > 32 || self.hm > 32 || self.ph > 32 || self.pm > 32 {
            return Err(bad("ZPAQL memory size out of range"));
        }
        let mut at = 0;
        for i in 0..self.n {
            let c = &self.comps[at..];
            at += comp_size(c[0]);
            let size = pow2(c[1]);
            let below = |j: u8| usize::from(j) < i;
            let ok = match c[0] {
                model::CONS => true,
                model::CM => {
                    mem = mem.saturating_add(size.saturating_mul(4));
                    c[1] <= 32
                }
                model::ICM => {
                    mem = mem.saturating_add(size.saturating_mul(64).saturating_add(1024));
                    c[1] <= 26
                }
                model::MATCH => {
                    mem = mem.saturating_add(size.saturating_mul(4).saturating_add(pow2(c[2])));
                    c[1] <= 32 && c[2] <= 32
                }
                model::AVG => below(c[1]) && below(c[2]),
                model::MIX2 => {
                    mem = mem.saturating_add(size.saturating_mul(2));
                    c[1] <= 32 && below(c[2]) && below(c[3])
                }
                model::MIX => {
                    // 32-bit weights plus their 16-bit copy, in whole lanes (see `model.rs`).
                    let lanes = u64::from(c[3]).div_ceil(model::LANES as u64);
                    mem = mem.saturating_add(
                        size.saturating_mul(6 * model::LANES as u64)
                            .saturating_mul(lanes),
                    );
                    c[1] <= 32
                        && below(c[2])
                        && c[3] >= 1
                        && usize::from(c[3]) <= i - usize::from(c[2])
                }
                model::ISSE => {
                    mem = mem.saturating_add(size.saturating_mul(64).saturating_add(2048));
                    c[1] <= 32 && below(c[2])
                }
                _ => {
                    // SSE
                    mem = mem.saturating_add(size.saturating_mul(128));
                    c[1] <= 32 && below(c[2]) && u32::from(c[3]) <= u32::from(c[4]) * 4
                }
            };
            if !ok {
                return Err(bad("invalid model component"));
            }
        }
        if mem > MAX_MEMORY {
            return Err(Error::Unsupported(format!(
                "ZPAQ block needs {} MiB of memory",
                mem >> 20
            )));
        }
        Ok(())
    }

    /// A short description for listings.
    pub(crate) fn method(&self) -> String {
        let transform = self.ph != 0 || self.pm != 0;
        match (self.n, transform) {
            (0, false) => "ZPAQ stored".into(),
            (0, true) => "ZPAQ transform".into(),
            (n, false) => format!("ZPAQ CM/{n}"),
            (n, true) => format!("ZPAQ CM/{n}+transform"),
        }
    }
}

/// Reads just the header of the block at `at`.
pub(crate) fn read_header(src: &BlobReader, at: u64) -> Result<Header> {
    let mut input = Input::new(src, at)?;
    if input.find_block(16)? != Some(at) {
        return Err(bad("block not found where expected"));
    }
    Header::read(&mut input)
}

/// A segment's header.
#[derive(Debug, Clone, Default)]
pub(crate) struct Segment {
    pub(crate) filename: Vec<u8>,
    pub(crate) comment: Vec<u8>,
}

enum Post {
    /// Expecting the postprocessor type byte at the start of the first segment.
    Start,
    Pass,
    /// Loading PCOMP: bytes still expected (`None` until the size is known).
    Loading {
        size: Option<usize>,
        lo: Option<u8>,
        code: Vec<u8>,
    },
    Prog(Box<Vm>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before a segment header or the end-of-block marker.
    Between,
    /// Inside a segment's data.
    Data,
    /// The data's end-of-segment code has been decoded.
    DataEnd,
    Done,
}

/// Decodes one block, segment by segment.
pub(crate) struct BlockDecoder {
    pub(crate) header: Header,
    input: Input,
    pred: Predictor,
    low: u32,
    high: u32,
    curr: u32,
    post: Post,
    state: State,
    /// A segment was skipped, so the model is out of step for later ones.
    skipped: bool,
    /// Decoded (postprocessed) bytes not yet handed out.
    pending: Vec<u8>,
    pending_at: usize,
}

impl BlockDecoder {
    /// Opens the block whose tag (or `zPQ`) is at `at`.
    pub(crate) fn open(src: &BlobReader, at: u64) -> Result<Self> {
        let mut input = Input::new(src, at)?;
        if input.find_block(16)? != Some(at) {
            return Err(bad("block not found where expected"));
        }
        Self::after_magic(input)
    }

    /// Continues with `input` just past `zPQ`.
    pub(crate) fn after_magic(mut input: Input) -> Result<Self> {
        let header = Header::read(&mut input)?;
        let pred = Predictor::new(&header);
        Ok(Self {
            header,
            input,
            pred,
            low: 1,
            high: u32::MAX,
            curr: 0,
            post: Post::Start,
            state: State::Between,
            skipped: false,
            pending: Vec::new(),
            pending_at: 0,
        })
    }

    /// Hands the input back (positioned after the block) once it is done.
    pub(crate) fn into_input(self) -> Input {
        self.input
    }

    /// Reads the next segment header, or `None` at the end of the block.
    pub(crate) fn next_segment(&mut self) -> Result<Option<Segment>> {
        match self.state {
            State::Data | State::DataEnd => {
                self.end_segment()?;
            }
            State::Done => return Ok(None),
            State::Between => {}
        }
        match self.input.byte()? {
            1 => {
                let filename = self.cstring()?;
                let comment = self.cstring()?;
                if self.input.byte()? != 0 {
                    return Err(bad("missing reserved byte in segment header"));
                }
                self.state = State::Data;
                Ok(Some(Segment { filename, comment }))
            }
            255 => {
                self.state = State::Done;
                Ok(None)
            }
            _ => Err(bad("missing segment or end of block")),
        }
    }

    fn cstring(&mut self) -> Result<Vec<u8>> {
        let mut s = Vec::new();
        loop {
            match self.input.byte()? {
                0 => return Ok(s),
                b if s.len() < MAX_NAME => s.push(b),
                _ => return Err(bad("segment name too long")),
            }
        }
    }

    /// Finishes the current segment (skipping undecoded data) and returns its SHA-1,
    /// if stored.
    pub(crate) fn end_segment(&mut self) -> Result<Option<[u8; 20]>> {
        let marker = match self.state {
            State::Data => {
                self.state = State::Between;
                self.skipped = true;
                self.skip()?
            }
            State::DataEnd => {
                self.state = State::Between;
                self.input.byte()?
            }
            _ => return Err(bad("no segment to end")),
        };
        self.pending.clear();
        self.pending_at = 0;
        match marker {
            254 => Ok(None),
            253 => {
                let mut sum = [0u8; 20];
                self.input.read_exact(&mut sum)?;
                Ok(Some(sum))
            }
            _ => Err(bad("missing end of segment marker")),
        }
    }

    /// libzpaq's `Decoder::skip`: finds the end of the segment's data without decoding
    /// it and returns the byte after it.
    fn skip(&mut self) -> Result<u8> {
        if self.pred.is_modeled() {
            while self.curr == 0 {
                self.curr = u32::from(self.input.byte()?);
            }
            while self.curr != 0 {
                self.curr = (self.curr << 8) | u32::from(self.input.byte()?);
            }
            loop {
                let c = self.input.byte()?;
                if c != 0 {
                    return Ok(c);
                }
            }
        }
        if self.curr == 0 {
            self.curr = self.be32()?;
        }
        while self.curr > 0 {
            let n = self.curr;
            self.discard(u64::from(n))?;
            self.curr = self.be32()?;
        }
        self.input.byte()
    }

    fn discard(&mut self, mut n: u64) -> Result<()> {
        let mut buf = [0u8; 4096];
        while n > 0 {
            let k = n.min(buf.len() as u64) as usize;
            self.input.read_exact(&mut buf[..k])?;
            n -= k as u64;
        }
        Ok(())
    }

    fn be32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.input.read_exact(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }

    /// Decodes one bit with probability `p`/65536 of a 1.
    fn decode_bit(&mut self, p: u32) -> Result<u32> {
        if self.curr < self.low || self.curr > self.high {
            return Err(bad("arithmetic decoding failed"));
        }
        let range = u64::from(self.high - self.low);
        let mid = self.low + ((range * u64::from(p)) >> 16) as u32;
        let y = if self.curr <= mid {
            self.high = mid;
            1
        } else {
            self.low = mid + 1;
            0
        };
        while (self.high ^ self.low) < 0x0100_0000 {
            self.high = (self.high << 8) | 255;
            self.low <<= 8;
            self.low += u32::from(self.low == 0);
            self.curr = (self.curr << 8) | u32::from(self.input.byte()?);
        }
        Ok(y)
    }

    /// libzpaq's `Decoder::decompress`: one byte, or `None` at the end of the segment.
    fn decode_byte(&mut self) -> Result<Option<u8>> {
        if self.pred.is_modeled() {
            if self.curr == 0 {
                self.curr = self.be32()?;
            }
            if self.decode_bit(0)? == 1 {
                if self.curr != 0 {
                    return Err(bad("bad end of segment"));
                }
                return Ok(None);
            }
            // `decode_bit` for the 8 bits of a byte, with the coder state kept in locals.
            let (mut low, mut high, mut curr) = (self.low, self.high, self.curr);
            let mut c = 1u32;
            let result = 'bits: loop {
                if c >= 256 {
                    break Ok(Some((c - 256) as u8));
                }
                if curr < low || curr > high {
                    break Err(bad("arithmetic decoding failed"));
                }
                let p = self.pred.predict() * 2 + 1;
                let mid = low + ((u64::from(high - low) * u64::from(p)) >> 16) as u32;
                let y = u32::from(curr <= mid);
                if y == 1 {
                    high = mid;
                } else {
                    low = mid + 1;
                }
                while (high ^ low) < 0x0100_0000 {
                    high = (high << 8) | 255;
                    low <<= 8;
                    low += u32::from(low == 0);
                    match self.input.byte() {
                        Ok(b) => curr = (curr << 8) | u32::from(b),
                        Err(e) => break 'bits Err(e),
                    }
                }
                c = 2 * c + y;
                if let Err(e) = self.pred.update(y) {
                    break Err(e);
                }
            };
            (self.low, self.high, self.curr) = (low, high, curr);
            result
        } else {
            if self.curr == 0 {
                self.curr = self.be32()?;
                if self.curr == 0 {
                    return Ok(None);
                }
            }
            self.curr -= 1;
            Ok(Some(self.input.byte()?))
        }
    }

    /// Feeds one decoded byte (or the end of segment) to the postprocessor.
    fn post(&mut self, c: Option<u8>) -> Result<()> {
        match &mut self.post {
            Post::Start => {
                self.post = match c {
                    Some(0) => Post::Pass,
                    Some(1) => Post::Loading {
                        size: None,
                        lo: None,
                        code: Vec::new(),
                    },
                    Some(_) => return Err(bad("unknown postprocessor type")),
                    None => return Err(bad("unexpected end of segment")),
                };
            }
            Post::Pass => {
                if let Some(c) = c {
                    self.pending.push(c);
                }
            }
            Post::Loading { size, lo, code } => {
                let c = c.ok_or_else(|| bad("unexpected end of segment"))?;
                match (*size, *lo) {
                    (None, None) => *lo = Some(c),
                    (None, Some(l)) => {
                        let s = usize::from(l) | usize::from(c) << 8;
                        if s == 0 {
                            return Err(bad("empty postprocessor program"));
                        }
                        *size = Some(s);
                    }
                    (Some(s), _) => {
                        code.push(c);
                        if code.len() == s {
                            let code = std::mem::take(code);
                            let h = &self.header;
                            self.post = Post::Prog(Box::new(Vm::new(&code, h.ph, h.pm)));
                        }
                    }
                }
            }
            Post::Prog(vm) => {
                vm.run(c.map_or(u32::MAX, u32::from))?;
                self.pending.append(&mut vm.out);
            }
        }
        Ok(())
    }

    fn loading(&self) -> bool {
        matches!(self.post, Post::Start | Post::Loading { .. })
    }

    /// Decodes until some output is pending or the segment's data ends. Returns false at
    /// the end.
    fn fill(&mut self) -> Result<bool> {
        match self.state {
            State::Data => {}
            State::DataEnd => return Ok(false),
            _ => return Err(bad("no segment data to read")),
        }
        if self.skipped {
            return Err(bad("cannot decode after a skipped segment"));
        }
        if self.pending_at == self.pending.len() {
            self.pending.clear();
            self.pending_at = 0;
        }
        while self.loading() {
            let c = self.decode_byte()?;
            self.post(c)?;
        }
        while self.pending_at == self.pending.len() {
            let c = self.decode_byte()?;
            self.post(c)?;
            if c.is_none() {
                self.state = State::DataEnd;
                return Ok(self.pending_at < self.pending.len());
            }
        }
        Ok(true)
    }

    /// Reads the current segment's decoded data; 0 at its end.
    pub(crate) fn read_data(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending_at == self.pending.len() && !self.fill()? {
            return Ok(0);
        }
        let n = buf.len().min(self.pending.len() - self.pending_at);
        buf[..n].copy_from_slice(&self.pending[self.pending_at..self.pending_at + n]);
        self.pending_at += n;
        Ok(n)
    }

    /// Decodes the rest of the segment into `out`, up to `limit` bytes in all.
    pub(crate) fn read_all(&mut self, out: &mut Vec<u8>, limit: usize) -> Result<()> {
        loop {
            if self.pending_at == self.pending.len() && !self.fill()? {
                return Ok(());
            }
            let avail = &self.pending[self.pending_at..];
            if out.len() + avail.len() > limit {
                return Err(bad("segment is larger than expected"));
            }
            out.extend_from_slice(avail);
            self.pending_at = self.pending.len();
        }
    }
}
