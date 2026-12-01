//! Cheap content heuristics for choosing how (or whether) to compress.

/// Order-0 entropy above ~7.9 bits/byte means general-purpose compressors will gain
/// almost nothing (already compressed or encrypted data), so storing is faster.
#[must_use]
pub fn looks_incompressible(sample: &[u8]) -> bool {
    const MIN: usize = 4096;
    if sample.len() < MIN {
        return false;
    }
    let sample = &sample[..sample.len().min(64 * 1024)];
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[usize::from(b)] += 1;
    }
    let n = sample.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum();
    entropy > 7.9
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_noise() {
        let mut x = 1u64;
        let noise: Vec<u8> = (0..65536)
            .map(|_| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (x >> 56) as u8
            })
            .collect();
        assert!(looks_incompressible(&noise));
        assert!(!looks_incompressible(&b"text ".repeat(20_000)));
        assert!(!looks_incompressible(&noise[..100]));
    }
}
