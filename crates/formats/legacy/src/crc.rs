//! The 16-bit CRCs of the legacy formats.

const fn table(poly: u16, reflected: bool) -> [u16; 256] {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = if reflected { i as u16 } else { (i as u16) << 8 };
        let mut k = 0;
        while k < 8 {
            c = if reflected {
                if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 }
            } else if c & 0x8000 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static ARC: [u16; 256] = table(0xa001, true);
static XMODEM: [u16; 256] = table(0x1021, false);

/// CRC-16/ARC (a.k.a. CRC-16/IBM, LHA, ZOO, ARC, StuffIt): reflected 0x8005, init 0.
#[must_use]
pub fn crc16_arc(crc: u16, data: &[u8]) -> u16 {
    data.iter()
        .fold(crc, |c, &b| (c >> 8) ^ ARC[usize::from((c as u8) ^ b)])
}

/// CRC-16/XMODEM (CCITT polynomial, MSB first, init 0): `PackIt`, `MacBinary`, `StuffIt` 5.
#[must_use]
pub fn crc16_xmodem(crc: u16, data: &[u8]) -> u16 {
    data.iter().fold(crc, |c, &b| {
        (c << 8) ^ XMODEM[usize::from((c >> 8) as u8 ^ b)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_values() {
        assert_eq!(crc16_arc(0, b"123456789"), 0xbb3d);
        assert_eq!(crc16_xmodem(0, b"123456789"), 0x31c3);
    }
}
