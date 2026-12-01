//! GF(2^16) with PAR2's field polynomial x^16 + x^12 + x^3 + x + 1 (0x1100B) and
//! generator 2: log/antilog tables for scalar work, and per-constant split tables (two
//! 256-entry halves) for multiplying whole slices.

use std::sync::OnceLock;

const POLY: u32 = 0x1_100b;
/// Order of the multiplicative group.
pub(crate) const ORDER: u32 = 65_535;

struct Tables {
    log: Vec<u16>,
    /// Twice the period, so `exp[log a + log b]` needs no reduction.
    exp: Vec<u16>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut log = vec![0u16; 1 << 16];
        let mut exp = vec![0u16; 2 * ORDER as usize];
        let mut x = 1u32;
        for i in 0..ORDER as usize {
            exp[i] = x as u16;
            exp[i + ORDER as usize] = x as u16;
            log[x as usize] = i as u16;
            x <<= 1;
            if x & 0x1_0000 != 0 {
                x ^= POLY;
            }
        }
        Tables { log, exp }
    })
}

pub(crate) fn mul(a: u16, b: u16) -> u16 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    t.exp[usize::from(t.log[usize::from(a)]) + usize::from(t.log[usize::from(b)])]
}

/// `a` to the power `e`.
pub(crate) fn pow(a: u16, e: u32) -> u16 {
    if e == 0 {
        return 1;
    }
    if a == 0 {
        return 0;
    }
    let t = tables();
    let l = u64::from(t.log[usize::from(a)]) * u64::from(e) % u64::from(ORDER);
    t.exp[l as usize]
}

/// 2 to the power `e`.
pub(crate) fn exp2(e: u32) -> u16 {
    tables().exp[(e % ORDER) as usize]
}

pub(crate) fn inv(a: u16) -> u16 {
    assert_ne!(a, 0, "zero has no inverse");
    let t = tables();
    t.exp[(ORDER - u32::from(t.log[usize::from(a)])) as usize]
}

/// The PAR2 constants of the first `count` input slices: 2^n for the successive `n` whose
/// greatest common divisor with 65535 is 1 (spec section "Reed-Solomon coding").
pub(crate) fn input_constants(count: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(count);
    let mut n = 0u32;
    while out.len() < count {
        if n % 3 != 0 && n % 5 != 0 && n % 17 != 0 && n % 257 != 0 {
            out.push(exp2(n));
        }
        n += 1;
    }
    out
}

/// Multiplication by one constant: `c * x = lo[x & 0xff] ^ hi[x >> 8]`.
pub(crate) struct MulTable {
    lo: [u16; 256],
    hi: [u16; 256],
    c: u16,
}

impl MulTable {
    pub(crate) fn new(c: u16) -> Self {
        // Linear over GF(2): each half is the XOR of the products with its set bits.
        let mut lo = [0u16; 256];
        let mut hi = [0u16; 256];
        for x in 1..256usize {
            let bit = x.trailing_zeros();
            lo[x] = lo[x & (x - 1)] ^ mul(c, 1 << bit);
            hi[x] = hi[x & (x - 1)] ^ mul(c, 1 << (bit + 8));
        }
        Self { lo, hi, c }
    }

    fn word(&self, w: u16) -> u16 {
        self.lo[usize::from(w as u8)] ^ self.hi[usize::from(w >> 8)]
    }

    /// `dst ^= c * src`, both read as little-endian 16-bit words of the same length.
    pub(crate) fn mul_add(&self, dst: &mut [u8], src: &[u8]) {
        debug_assert_eq!(dst.len(), src.len());
        match self.c {
            0 => return,
            1 => {
                xor(dst, src);
                return;
            }
            _ => {}
        }
        let (d8, d_rest) = dst.as_chunks_mut::<8>();
        let (s8, s_rest) = src.as_chunks::<8>();
        for (d, s) in d8.iter_mut().zip(s8) {
            let v = u64::from_le_bytes(*s);
            let r = u64::from(self.word(v as u16))
                | u64::from(self.word((v >> 16) as u16)) << 16
                | u64::from(self.word((v >> 32) as u16)) << 32
                | u64::from(self.word((v >> 48) as u16)) << 48;
            *d = (u64::from_le_bytes(*d) ^ r).to_le_bytes();
        }
        let (d2, _) = d_rest.as_chunks_mut::<2>();
        let (s2, _) = s_rest.as_chunks::<2>();
        for (d, s) in d2.iter_mut().zip(s2) {
            let r = self.word(u16::from_le_bytes(*s));
            *d = (u16::from_le_bytes(*d) ^ r).to_le_bytes();
        }
    }
}

fn xor(dst: &mut [u8], src: &[u8]) {
    let (d8, d_rest) = dst.as_chunks_mut::<8>();
    let (s8, s_rest) = src.as_chunks::<8>();
    for (d, s) in d8.iter_mut().zip(s8) {
        *d = (u64::from_le_bytes(*d) ^ u64::from_le_bytes(*s)).to_le_bytes();
    }
    for (d, s) in d_rest.iter_mut().zip(s_rest) {
        *d ^= s;
    }
}

/// Inverts the square matrix `m` (row-major, `n` x `n`) by Gauss-Jordan elimination;
/// `None` when it is singular.
pub(crate) fn invert(mut m: Vec<u16>, n: usize) -> Option<Vec<u16>> {
    let mut out = vec![0u16; n * n];
    for i in 0..n {
        out[i * n + i] = 1;
    }
    for col in 0..n {
        let pivot = (col..n).find(|&r| m[r * n + col] != 0)?;
        if pivot != col {
            for k in 0..n {
                m.swap(pivot * n + k, col * n + k);
                out.swap(pivot * n + k, col * n + k);
            }
        }
        let f = inv(m[col * n + col]);
        for k in 0..n {
            m[col * n + k] = mul(m[col * n + k], f);
            out[col * n + k] = mul(out[col * n + k], f);
        }
        for r in 0..n {
            let g = m[r * n + col];
            if r != col && g != 0 {
                for k in 0..n {
                    m[r * n + k] ^= mul(g, m[col * n + k]);
                    out[r * n + k] ^= mul(g, out[col * n + k]);
                }
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_basics() {
        assert_eq!(exp2(16), 0x100b);
        for a in [1u16, 2, 3, 0x100b, 0xffff, 12345] {
            assert_eq!(mul(a, inv(a)), 1);
            let t = MulTable::new(a);
            for x in [0u16, 1, 2, 0x8000, 0xffff, 777] {
                assert_eq!(t.word(x), mul(a, x));
            }
        }
        assert_eq!(pow(2, 65_535), 1);
        assert_eq!(pow(3, 2), mul(3, 3));
        // The first constants skip logs 3, 5, 6, 9, 10, 12, 15, ...
        assert_eq!(input_constants(5), [2, 4, 16, 128, 256]);
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn matrix_inverse() {
        let c = input_constants(4);
        let n = 4;
        let m: Vec<u16> = (0..n)
            .flat_map(|e| c.iter().map(move |&x| pow(x, e as u32)))
            .collect();
        let i = invert(m.clone(), n).unwrap();
        for r in 0..n {
            for col in 0..n {
                let mut s = 0;
                for k in 0..n {
                    s ^= mul(m[r * n + k], i[k * n + col]);
                }
                assert_eq!(s, u16::from(r == col));
            }
        }
        assert!(invert(vec![1, 1, 1, 1], 2).is_none());
    }
}
