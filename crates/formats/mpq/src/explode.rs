//! PKWARE Data Compression Library "explode", after Mark Adler's `blast.c` from zlib's
//! contrib directory (zlib licence).

const MAXBITS: usize = 13;

/// A canonical Huffman code whose codes are stored bit-inverted.
struct Code {
    count: [u16; MAXBITS + 1],
    symbol: Vec<u16>,
}

impl Code {
    /// Builds from blast's compact form: each byte is a length (low nibble) and a repeat
    /// count minus one (high nibble).
    fn new(rep: &[u8]) -> Self {
        let mut lengths = Vec::new();
        for &r in rep {
            for _ in 0..=(r >> 4) {
                lengths.push(usize::from(r & 15));
            }
        }
        let mut count = [0u16; MAXBITS + 1];
        for &len in &lengths {
            count[len] += 1;
        }
        let mut offs = [0usize; MAXBITS + 2];
        for len in 1..=MAXBITS {
            offs[len + 1] = offs[len] + usize::from(count[len]);
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbol[offs[len]] = sym as u16;
                offs[len] += 1;
            }
        }
        Self { count, symbol }
    }
}

const LITLEN: [u8; 98] = [
    11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8, 7, 6, 55,
    8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8,
    25, 11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27, 44,
    253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45, 44, 173,
];
const LENLEN: [u8; 6] = [2, 35, 36, 53, 38, 23];
const DISTLEN: [u8; 7] = [2, 20, 53, 230, 247, 151, 248];
const BASE: [u16; 16] = [3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264];
const EXTRA: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

struct Codes {
    lit: Code,
    len: Code,
    dist: Code,
}

fn codes() -> &'static Codes {
    static CODES: std::sync::OnceLock<Codes> = std::sync::OnceLock::new();
    CODES.get_or_init(|| Codes {
        lit: Code::new(&LITLEN),
        len: Code::new(&LENLEN),
        dist: Code::new(&DISTLEN),
    })
}

struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    buf: u32,
    cnt: u32,
}

impl Bits<'_> {
    fn bits(&mut self, n: u32) -> Option<u32> {
        while self.cnt < n {
            let &b = self.data.get(self.at)?;
            self.at += 1;
            self.buf |= u32::from(b) << self.cnt;
            self.cnt += 8;
        }
        let v = self.buf & ((1u32 << n) - 1);
        self.buf >>= n;
        self.cnt -= n;
        Some(v)
    }

    fn decode(&mut self, h: &Code) -> Option<u16> {
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for &count in &h.count[1..] {
            code |= self.bits(1)? as usize ^ 1;
            let count = usize::from(count);
            if code < first + count {
                return h.symbol.get(index + code - first).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

/// Decodes one imploded stream, producing at most `limit` bytes. Stops at the end code or
/// once `limit` bytes are out.
pub(crate) fn explode(input: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    const TRUNCATED: &str = "PKWARE stream is truncated";
    let c = codes();
    let mut s = Bits {
        data: input,
        at: 0,
        buf: 0,
        cnt: 0,
    };
    let lit = s.bits(8).ok_or(TRUNCATED)?;
    let dict = s.bits(8).ok_or(TRUNCATED)?;
    if lit > 1 || !(4..=6).contains(&dict) {
        return Err("bad PKWARE stream header");
    }
    let mut out = Vec::with_capacity(limit.min(1 << 16));
    while out.len() < limit {
        if s.bits(1).ok_or(TRUNCATED)? == 1 {
            let sym = usize::from(s.decode(&c.len).ok_or("bad PKWARE length code")?);
            let len =
                usize::from(BASE[sym]) + s.bits(u32::from(EXTRA[sym])).ok_or(TRUNCATED)? as usize;
            if len == 519 {
                break;
            }
            let shift = if len == 2 { 2 } else { dict };
            let upper = u32::from(s.decode(&c.dist).ok_or("bad PKWARE distance code")?);
            let back = ((upper << shift) + s.bits(shift).ok_or(TRUNCATED)? + 1) as usize;
            if back > out.len() {
                return Err("PKWARE distance too far back");
            }
            let len = len.min(limit - out.len());
            let from = out.len() - back;
            for i in 0..len {
                let b = out[from + i];
                out.push(b);
            }
        } else {
            let b = if lit == 1 {
                s.decode(&c.lit).ok_or("bad PKWARE literal code")? as u8
            } else {
                s.bits(8).ok_or(TRUNCATED)? as u8
            };
            out.push(b);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn blast_example() {
        // The example from blast.c's comments: "AIAIAIAIAIAIA".
        let packed = [0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f];
        assert_eq!(super::explode(&packed, 100).unwrap(), b"AIAIAIAIAIAIA");
    }
}
