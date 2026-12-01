//! Storm's IMA ADPCM variant for WAVE sectors (after `StormLib`'s `adpcm.cpp`, MIT).

const NEXT_STEP: [i8; 32] = [
    -1, 0, -1, 4, -1, 2, -1, 6, -1, 1, -1, 5, -1, 3, -1, 7, -1, 1, -1, 5, -1, 3, -1, 7, -1, 2, -1,
    4, -1, 6, -1, 8,
];

const STEP_SIZE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

const INITIAL_STEP: usize = 0x2c;

fn decode_sample(predicted: i32, encoded: u8, step: i32, shift: u8) -> i32 {
    let mut diff = step.checked_shr(u32::from(shift)).unwrap_or(0);
    for bit in 0..6 {
        if encoded & (1 << bit) != 0 {
            diff += step >> bit;
        }
    }
    if encoded & 0x40 != 0 {
        (predicted - diff).max(-32768)
    } else {
        (predicted + diff).min(32767)
    }
}

/// Decodes `channels` (1 or 2) interleaved channels of 16-bit samples, producing at most
/// `limit` bytes.
pub(crate) fn decompress(input: &[u8], limit: usize, channels: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limit.min(1 << 16));
    let Some(&shift) = input.get(1) else {
        return out;
    };
    let mut predicted = [0i32; 2];
    let mut steps = [INITIAL_STEP; 2];
    let mut at = 2;
    for p in predicted.iter_mut().take(channels) {
        let Some(s) = input.get(at..at + 2) else {
            return out;
        };
        at += 2;
        *p = i32::from(i16::from_le_bytes([s[0], s[1]]));
        if out.len() + 2 > limit {
            return out;
        }
        out.extend_from_slice(&s[..2]);
    }
    let mut ch = channels - 1;
    for &encoded in &input[at..] {
        ch = (ch + 1) % channels;
        match encoded {
            0x80 => {
                steps[ch] = steps[ch].saturating_sub(1);
                if out.len() + 2 > limit {
                    break;
                }
                out.extend_from_slice(&(predicted[ch] as i16).to_le_bytes());
            }
            0x81 => {
                steps[ch] = (steps[ch] + 8).min(88);
                ch = (ch + 1) % channels;
            }
            _ => {
                let step = STEP_SIZE[steps[ch]];
                predicted[ch] = decode_sample(predicted[ch], encoded, step, shift);
                if out.len() + 2 > limit {
                    break;
                }
                out.extend_from_slice(&(predicted[ch] as i16).to_le_bytes());
                steps[ch] = steps[ch]
                    .saturating_add_signed(isize::from(NEXT_STEP[usize::from(encoded & 0x1f)]))
                    .min(88);
            }
        }
    }
    out
}
