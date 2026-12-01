//! ARC/PAK method decoders, taken from binid's `arc_content.rs` (same author, MIT OR
//! Apache-2.0) with only visibility and error plumbing changed.

#![allow(clippy::all, clippy::pedantic)]

/// Declared sizes come from untrusted headers: reserve at most this much up front and
/// let the output grow as it is actually decoded.
const PREALLOC: usize = 1 << 20;

const CRUNCH5_DICTIONARY_SIZE: usize = 4096;
const CRUNCH5_NO_PREFIX: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct Crunch5Entry {
    used: bool,
    prefix: u16,
    suffix: u8,
    next: Option<u16>,
}

impl Crunch5Entry {
    const EMPTY: Self = Self {
        used: false,
        prefix: CRUNCH5_NO_PREFIX,
        suffix: 0,
        next: None,
    };
}

fn crunch5_hash(prefix: u16, suffix: u8) -> usize {
    let key = (u32::from(prefix).wrapping_add(u32::from(suffix)) | 0x0800) & 0xffff;
    ((key * key) >> 6 & 0x0fff) as usize
}

fn crunch7_hash(prefix: u16, suffix: u8) -> usize {
    // SEA ARC 5.21's `newh` function: (((pred + foll) & 0xffff) * 15073) & 0xfff.
    (u32::from(prefix.wrapping_add(u16::from(suffix))).wrapping_mul(15_073) & 0x0fff) as usize
}

fn crunch_hash(prefix: u16, suffix: u8, fast_hash: bool) -> usize {
    if fast_hash {
        crunch7_hash(prefix, suffix)
    } else {
        crunch5_hash(prefix, suffix)
    }
}

fn crunch_insertion_slot(
    entries: &[Crunch5Entry],
    prefix: u16,
    suffix: u8,
    fast_hash: bool,
) -> Option<usize> {
    let initial = crunch_hash(prefix, suffix, fast_hash);
    if !entries[initial].used {
        return Some(initial);
    }
    let mut tail = initial;
    let mut links = 0usize;
    while let Some(next) = entries[tail].next {
        tail = usize::from(next);
        links += 1;
        if links >= entries.len() {
            return None;
        }
    }
    let mut candidate = (tail + 101) & (CRUNCH5_DICTIONARY_SIZE - 1);
    for _ in 0..CRUNCH5_DICTIONARY_SIZE {
        if !entries[candidate].used {
            return Some(candidate);
        }
        candidate = (candidate + 1) & (CRUNCH5_DICTIONARY_SIZE - 1);
    }
    None
}

fn crunch_insert(
    entries: &mut [Crunch5Entry],
    prefix: u16,
    suffix: u8,
    count: &mut usize,
    fast_hash: bool,
) -> Option<usize> {
    if *count >= entries.len() {
        return None;
    }
    let initial = crunch_hash(prefix, suffix, fast_hash);
    let slot = crunch_insertion_slot(entries, prefix, suffix, fast_hash)?;
    if slot != initial {
        let mut tail = initial;
        while let Some(next) = entries[tail].next {
            tail = usize::from(next);
        }
        entries[tail].next = u16::try_from(slot).ok();
    }
    entries[slot] = Crunch5Entry {
        used: true,
        prefix,
        suffix,
        next: None,
    };
    *count += 1;
    Some(slot)
}

fn crunch5_expand(
    entries: &[Crunch5Entry],
    code: usize,
    reversed: &mut Vec<u8>,
) -> Result<u8, String> {
    reversed.clear();
    let mut current = code;
    for _ in 0..CRUNCH5_DICTIONARY_SIZE {
        let entry = entries
            .get(current)
            .filter(|entry| entry.used)
            .ok_or("ARC method 5 references an undefined dictionary code")?;
        reversed.push(entry.suffix);
        if entry.prefix == CRUNCH5_NO_PREFIX {
            reversed.reverse();
            return reversed
                .first()
                .copied()
                .ok_or_else(|| "ARC method 5 dictionary string is empty".into());
        }
        current = usize::from(entry.prefix);
    }
    Err("ARC method 5 dictionary prefix cycle or overlong string".into())
}

/// Read method-5's fixed 12-bit, hash-indexed LZW payload. Each pair of codes
/// is stored as three bytes; an odd final code occupies two bytes and has an
/// unused low nibble. The dictionary code is a historical hash-table slot,
/// not a sequential LZW index.
pub(crate) fn decode_crunch5(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    decode_crunch(input, expected, false)
}

pub(crate) fn decode_crunch7(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    decode_crunch(input, expected, true).map_err(|error| error.replace("method 5", "method 7"))
}

/// Method 8 carries a max-code-width byte (12) before its dynamic LZW stream. Method 9
/// (Squashing) omits that byte and uses a 13-bit code/table. Both begin with 9-bit codes, use
/// CLEAR=256 and first dictionary code 257, and store codes least-significant-bit first.
pub(crate) fn decode_crunch8(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let (&max_bits, coded) = input
        .split_first()
        .ok_or("truncated ARC method 8 max-code-width byte")?;
    if max_bits != 12 {
        return Err(format!(
            "ARC method 8 code width {max_bits} is unsupported; ARC 5.21 requires 12"
        ));
    }
    decode_dynamic_lzw(coded, expected, 12, "method 8")
}

pub(crate) fn decode_squash9(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    decode_dynamic_lzw(input, expected, 13, "method 9")
}

/// PAK method 10's adaptive, usage-replacing LZW variant. The method-10 stream is followed by
/// ARC's RLE90 transform. This follows the independently maintained XADMaster
/// `XADARCCrushHandle` and the reverse-engineered `unarc-rs` implementation. The caller applies
/// final declared-size and CRC checks after the bounded RLE90 stage.
pub(crate) fn decode_crushed10(input: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    const DICTIONARY_SIZE: usize = 8192;
    const FIRST_DYNAMIC: usize = 257;
    const EOF_CODE: usize = 256;
    const NO_PREFIX: u16 = u16::MAX;

    #[derive(Clone, Copy)]
    struct Entry {
        prefix: u16,
        byte: u8,
    }

    let mut dictionary = vec![
        Entry {
            prefix: NO_PREFIX,
            byte: 0
        };
        DICTIONARY_SIZE
    ];
    for (index, entry) in dictionary.iter_mut().enumerate().take(256) {
        entry.byte = index as u8;
    }
    let mut usage = vec![0u8; DICTIONARY_SIZE];
    usage[..FIRST_DYNAMIC].fill(4);
    let mut table_size = FIRST_DYNAMIC;
    let mut code_width = 1u8;
    let mut next_width_bump = 2usize;
    let mut literal_mode = true;
    let mut recent_strings = [false; 500];
    let mut recent_cursor = 0usize;
    let mut recent_string_count = 0usize;
    let mut replacement_cursor = FIRST_DYNAMIC;
    let mut previous_symbol: Option<usize> = None;
    let mut bit_cursor = 0usize;
    let mut packed_output = Vec::new();
    packed_output
        .try_reserve_exact(max_output.min(64 * 1024))
        .map_err(|_| "ARC method 10 output allocation failed")?;
    let mut reverse_phrase = Vec::with_capacity(DICTIONARY_SIZE.min(4096));

    let read_bits = |bit_cursor: &mut usize, width: u8| -> Result<usize, String> {
        let end = bit_cursor
            .checked_add(usize::from(width))
            .ok_or("ARC method 10 bit offset overflow")?;
        if end > input.len().saturating_mul(8) {
            return Err("truncated ARC method 10 code".into());
        }
        let mut value = 0usize;
        for shift in 0..width {
            let bit = *bit_cursor + usize::from(shift);
            let set = (input[bit / 8] >> (bit % 8)) & 1;
            value |= usize::from(set) << shift;
        }
        *bit_cursor = end;
        Ok(value)
    };

    loop {
        let symbol = if literal_mode {
            if read_bits(&mut bit_cursor, 1)? != 0 {
                read_bits(&mut bit_cursor, code_width)? + 256
            } else {
                read_bits(&mut bit_cursor, 8)?
            }
        } else {
            let code = read_bits(&mut bit_cursor, code_width)?;
            if code < 0x100 { code ^ 0xff } else { code }
        };
        if symbol == EOF_CODE {
            break;
        }
        if symbol >= DICTIONARY_SIZE || symbol > table_size {
            return Err("ARC method 10 references an invalid dictionary code".into());
        }

        // Mark this phrase's complete ancestry as recently used. The special next-code
        // (KwKwK) phrase has not been inserted yet, so mark its predecessor.
        let mut marked = if symbol < table_size {
            symbol
        } else {
            previous_symbol.ok_or("ARC method 10 first code is an undefined dictionary code")?
        };
        let mut reached_root = false;
        for _ in 0..DICTIONARY_SIZE {
            usage[marked] = 4;
            let prefix = dictionary[marked].prefix;
            if prefix == NO_PREFIX {
                reached_root = true;
                break;
            }
            marked = usize::from(prefix);
        }
        if !reached_root {
            return Err("ARC method 10 dictionary chain is cyclic".into());
        }

        if recent_strings[recent_cursor] {
            recent_string_count = recent_string_count.saturating_sub(1);
        }
        let is_string = symbol >= 256;
        recent_strings[recent_cursor] = is_string;
        if is_string {
            recent_string_count += 1;
        }
        recent_cursor = (recent_cursor + 1) % recent_strings.len();
        let new_literal_mode = recent_string_count < 375;
        if new_literal_mode != literal_mode {
            literal_mode = new_literal_mode;
            next_width_bump = 1usize << code_width;
            if !literal_mode {
                next_width_bump = next_width_bump.saturating_sub(0x100);
            }
        }

        reverse_phrase.clear();
        let special_next_code = symbol == table_size;
        let phrase_symbol = if special_next_code {
            previous_symbol.ok_or("ARC method 10 KwKwK code has no previous phrase")?
        } else {
            symbol
        };
        let mut cursor = phrase_symbol;
        let mut reached_root = false;
        for _ in 0..DICTIONARY_SIZE {
            let entry = dictionary[cursor];
            reverse_phrase.push(entry.byte);
            if entry.prefix == NO_PREFIX {
                reached_root = true;
                break;
            }
            cursor = usize::from(entry.prefix);
        }
        if !reached_root || reverse_phrase.is_empty() {
            return Err("ARC method 10 dictionary phrase is invalid".into());
        }
        let first_byte = *reverse_phrase.last().expect("nonempty phrase");
        let extra = if special_next_code { 1 } else { 0 };
        let end = packed_output
            .len()
            .checked_add(reverse_phrase.len())
            .and_then(|length| length.checked_add(extra))
            .ok_or("ARC method 10 output length overflow")?;
        if end > max_output {
            return Err("ARC method 10 intermediate output exceeds limit".into());
        }
        packed_output
            .try_reserve(end.saturating_sub(packed_output.len()))
            .map_err(|_| "ARC method 10 output allocation failed")?;
        packed_output.extend(reverse_phrase.iter().rev().copied());
        if special_next_code {
            packed_output.push(first_byte);
        }

        if let Some(previous) = previous_symbol {
            if table_size < DICTIONARY_SIZE {
                dictionary[table_size] = Entry {
                    prefix: u16::try_from(previous)
                        .map_err(|_| "ARC method 10 dictionary prefix overflows")?,
                    byte: first_byte,
                };
                usage[table_size] = 2;
                table_size += 1;
            } else {
                let mut minimum_index = FIRST_DYNAMIC;
                let mut minimum_usage = u8::MAX;
                let mut index = replacement_cursor;
                loop {
                    index += 1;
                    if index == DICTIONARY_SIZE {
                        index = FIRST_DYNAMIC;
                    }
                    if usage[index] < minimum_usage {
                        minimum_index = index;
                        minimum_usage = usage[index];
                    }
                    usage[index] = usage[index].saturating_sub(1);
                    if usage[index] == 0 || index == replacement_cursor {
                        break;
                    }
                }
                replacement_cursor = index;
                dictionary[minimum_index] = Entry {
                    prefix: u16::try_from(previous)
                        .map_err(|_| "ARC method 10 dictionary prefix overflows")?,
                    byte: first_byte,
                };
                usage[minimum_index] = 2;
            }
        }
        previous_symbol = Some(symbol);

        let added = table_size.saturating_sub(FIRST_DYNAMIC);
        if added >= next_width_bump && code_width < 13 {
            code_width += 1;
            next_width_bump = 1usize << code_width;
            if !literal_mode {
                next_width_bump = next_width_bump.saturating_sub(0x100);
            }
        }
    }
    Ok(packed_output)
}

/// PAK method 11 (Distilled): a dynamic Huffman tree for literal/length symbols and a
/// fixed Huffman code for the high offset bits, followed by position-dependent low bits.
/// The stream is LSB-first and ends with symbol 256. The tree is validated before any output
/// is produced; output is capped at the member's declared size, and the caller verifies both
/// exact size and ARC's CRC-16.
pub(crate) fn decode_distilled11(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    const MAX_NODES: usize = 0x274;
    const MAX_SYMBOL: usize = 314;
    const EOF_SYMBOL: usize = 256;
    const WINDOW_SIZE: usize = 8192;
    const OFFSET_WIDTHS: [u8; 64] = [
        3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
        8, 8, 8, 8,
    ];
    const OFFSET_CODES: [u8; 64] = [
        0x00, 0x02, 0x04, 0x0c, 0x01, 0x06, 0x0a, 0x0e, 0x11, 0x16, 0x1a, 0x1e, 0x05, 0x09, 0x0d,
        0x15, 0x19, 0x1d, 0x25, 0x29, 0x2d, 0x35, 0x39, 0x3d, 0x03, 0x07, 0x0b, 0x13, 0x17, 0x1b,
        0x23, 0x27, 0x2b, 0x33, 0x37, 0x3b, 0x43, 0x47, 0x4b, 0x53, 0x57, 0x5b, 0x63, 0x67, 0x6b,
        0x73, 0x77, 0x7b, 0x0f, 0x1f, 0x2f, 0x3f, 0x4f, 0x5f, 0x6f, 0x7f, 0x8f, 0x9f, 0xaf, 0xbf,
        0xcf, 0xdf, 0xef, 0xff,
    ];

    struct Bits<'a> {
        bytes: &'a [u8],
        cursor: usize,
    }
    impl Bits<'_> {
        fn read(&mut self, count: usize) -> Result<usize, String> {
            let end = self
                .cursor
                .checked_add(count)
                .ok_or("ARC method 11 bit offset overflow")?;
            let total = self
                .bytes
                .len()
                .checked_mul(8)
                .ok_or("ARC method 11 input bit length overflow")?;
            if end > total || count > usize::BITS as usize {
                return Err("truncated ARC method 11 bitstream".into());
            }
            let mut value = 0usize;
            for shift in 0..count {
                let bit = self.cursor + shift;
                value |= usize::from((self.bytes[bit / 8] >> (bit % 8)) & 1) << shift;
            }
            self.cursor = end;
            Ok(value)
        }
    }

    fn validate_tree(
        node_data: &[u16],
        num_nodes: usize,
        node: usize,
        state: &mut [u8],
        depth: usize,
    ) -> Result<(), String> {
        if depth > num_nodes / 2 {
            return Err("ARC method 11 Huffman tree depth exceeds bound".into());
        }
        let slot = node / 2;
        match state.get(slot).copied() {
            Some(1) => return Err("ARC method 11 Huffman tree contains a cycle".into()),
            Some(2) => return Ok(()),
            Some(0) => {}
            _ => return Err("ARC method 11 Huffman node index is invalid".into()),
        }
        state[slot] = 1;
        for child in &node_data[node..node + 2] {
            let child = usize::from(*child);
            if child < num_nodes {
                validate_tree(node_data, num_nodes, child, state, depth + 1)?;
            }
        }
        state[slot] = 2;
        Ok(())
    }

    fn read_symbol(
        bits: &mut Bits<'_>,
        node_data: &[u16],
        num_nodes: usize,
    ) -> Result<usize, String> {
        let mut node = num_nodes - 2;
        for _ in 0..=num_nodes / 2 {
            if node >= num_nodes || node & 1 != 0 || node + 1 >= num_nodes {
                return Err("ARC method 11 Huffman tree references an invalid node".into());
            }
            let branch = bits.read(1)?;
            let child = usize::from(node_data[node + branch]);
            if child >= num_nodes {
                let symbol = child - num_nodes;
                if symbol > MAX_SYMBOL {
                    return Err("ARC method 11 Huffman symbol exceeds format range".into());
                }
                return Ok(symbol);
            }
            node = child;
        }
        Err("ARC method 11 Huffman traversal exceeds bound".into())
    }

    fn extra_bits(position: usize) -> usize {
        if position >= 0x0fc4 {
            7
        } else if position >= 0x07c4 {
            6
        } else if position >= 0x03c4 {
            5
        } else if position >= 0x01c4 {
            4
        } else if position >= 0x00c4 {
            3
        } else if position >= 0x0044 {
            2
        } else if position >= 0x0004 {
            1
        } else {
            0
        }
    }

    fn read_offset_symbol(
        bits: &mut Bits<'_>,
        widths: &[u8; 64],
        codes: &[u8; 64],
    ) -> Result<usize, String> {
        let mut code = 0u8;
        for width in 1..=8 {
            code |= (bits.read(1)? as u8) << (width - 1);
            if let Some(symbol) =
                widths
                    .iter()
                    .zip(codes)
                    .position(|(candidate_width, candidate_code)| {
                        usize::from(*candidate_width) == width && *candidate_code == code
                    })
            {
                return Ok(symbol);
            }
        }
        Err("ARC method 11 has an invalid offset Huffman code".into())
    }

    if input.len() < 3 {
        return Err("truncated ARC method 11 header".into());
    }
    let num_nodes = usize::from(u16::from_le_bytes([input[0], input[1]]));
    let code_length = usize::from(input[2]);
    if !(2..=MAX_NODES).contains(&num_nodes) || num_nodes & 1 != 0 {
        return Err("ARC method 11 has an invalid Huffman node count".into());
    }
    if !(1..=16).contains(&code_length) {
        return Err("ARC method 11 has an invalid Huffman node width".into());
    }
    let mut bits = Bits {
        bytes: &input[3..],
        cursor: 0,
    };
    let mut node_data = Vec::with_capacity(num_nodes);
    for _ in 0..num_nodes {
        let child = bits.read(code_length)?;
        let child = u16::try_from(child).map_err(|_| "ARC method 11 tree value overflows")?;
        if usize::from(child) < num_nodes {
            if child & 1 != 0 || usize::from(child) + 1 >= num_nodes {
                return Err("ARC method 11 tree contains an invalid branch pointer".into());
            }
        } else if usize::from(child) - num_nodes > MAX_SYMBOL {
            return Err("ARC method 11 tree contains an invalid leaf symbol".into());
        }
        node_data.push(child);
    }
    let mut state = vec![0; num_nodes / 2];
    for node in (0..num_nodes).step_by(2) {
        validate_tree(&node_data, num_nodes, node, &mut state, 0)?;
    }

    let mut output = Vec::new();
    output
        .try_reserve_exact(expected.min(64 * 1024))
        .map_err(|_| "ARC method 11 output allocation failed")?;
    loop {
        let symbol = read_symbol(&mut bits, &node_data, num_nodes)?;
        if symbol == EOF_SYMBOL {
            break;
        }
        if symbol <= 0xff {
            push_bounded(&mut output, symbol as u8, 1, expected)?;
            continue;
        }

        let length = symbol - 254;
        let base = read_offset_symbol(&mut bits, &OFFSET_WIDTHS, &OFFSET_CODES)?;
        let low_width = extra_bits(output.len());
        let low = bits.read(low_width)?;
        let distance = (base << low_width)
            .checked_add(low)
            .and_then(|value| value.checked_add(1))
            .filter(|value| *value <= WINDOW_SIZE)
            .ok_or("ARC method 11 match offset exceeds its 8 KiB window")?;
        if output
            .len()
            .checked_add(length)
            .filter(|end| *end <= expected)
            .is_none()
        {
            return Err("ARC method 11 decoded output exceeds declared size".into());
        }
        for _ in 0..length {
            let source = if distance <= output.len() {
                output.len() - distance
            } else {
                usize::MAX
            };
            let byte = if source == usize::MAX {
                0x20
            } else {
                output[source]
            };
            output.push(byte);
        }
    }
    if output.len() != expected {
        return Err(format!(
            "ARC method 11 output length mismatch: expected {expected}, got {}",
            output.len()
        ));
    }
    Ok(output)
}

fn decode_dynamic_lzw(
    coded: &[u8],
    expected: usize,
    max_bits: u8,
    method: &str,
) -> Result<Vec<u8>, String> {
    const FIRST_CODE: usize = 257;
    const CLEAR_CODE: usize = 256;
    let dictionary_size = 1usize << max_bits;
    let mut prefix = vec![0_u16; dictionary_size];
    let mut suffix = vec![0_u8; dictionary_size];
    let mut next_code = FIRST_CODE;
    let mut code_width = 9_u8;
    let mut bit_accumulator = 0_u64;
    let mut buffered_bits = 0_u8;
    let mut input_cursor = 0usize;
    let mut output = Vec::new();
    output
        .try_reserve_exact(expected.min(64 * 1024))
        .map_err(|_| format!("ARC {method} output buffer allocation failed"))?;
    let mut previous_code: Option<usize> = None;
    let mut clear_requires_literal = false;
    let mut previous_phrase = Vec::new();
    let mut reverse_phrase = Vec::new();
    reverse_phrase
        .try_reserve_exact(dictionary_size)
        .map_err(|_| format!("ARC {method} dictionary scratch allocation failed"))?;

    loop {
        if code_width < max_bits && next_code >= (1usize << code_width) {
            code_width += 1;
        }
        while buffered_bits < code_width {
            let Some(&byte) = coded.get(input_cursor) else {
                break;
            };
            bit_accumulator |= u64::from(byte) << buffered_bits;
            buffered_bits += 8;
            input_cursor += 1;
        }
        if buffered_bits < code_width {
            break;
        }
        let mask = (1_u64 << code_width) - 1;
        let code = (bit_accumulator & mask) as usize;
        bit_accumulator >>= code_width;
        buffered_bits -= code_width;

        if code == CLEAR_CODE {
            if previous_code.is_none() {
                return Err(format!(
                    "ARC {method} CLEAR code is not preceded by a data code"
                ));
            }
            next_code = FIRST_CODE;
            code_width = 9;
            previous_code = None;
            previous_phrase.clear();
            clear_requires_literal = true;
            continue;
        }

        let current_phrase = if previous_code.is_none() {
            if code >= 256 {
                return Err(format!(
                    "ARC {method} first code after reset is not a literal"
                ));
            }
            clear_requires_literal = false;
            vec![code as u8]
        } else if code < next_code {
            dynamic_lzw_expand(
                code,
                &prefix,
                &suffix,
                next_code,
                &mut reverse_phrase,
                method,
            )?;
            let mut phrase = Vec::new();
            phrase
                .try_reserve_exact(reverse_phrase.len())
                .map_err(|_| format!("ARC {method} phrase allocation failed"))?;
            phrase.extend(reverse_phrase.iter().rev().copied());
            phrase
        } else if code == next_code {
            let first = *previous_phrase
                .first()
                .ok_or_else(|| format!("ARC {method} previous dictionary phrase is empty"))?;
            let mut phrase = Vec::new();
            phrase
                .try_reserve_exact(previous_phrase.len().saturating_add(1))
                .map_err(|_| format!("ARC {method} phrase allocation failed"))?;
            phrase.extend_from_slice(&previous_phrase);
            phrase.push(first);
            phrase
        } else {
            return Err(format!(
                "ARC {method} references an undefined dictionary code"
            ));
        };

        let output_end = output
            .len()
            .checked_add(current_phrase.len())
            .ok_or_else(|| format!("ARC {method} output length overflows"))?;
        if output_end > expected {
            return Err(format!("ARC {method} decoded output exceeds declared size"));
        }
        output
            .try_reserve(current_phrase.len())
            .map_err(|_| format!("ARC {method} output allocation failed"))?;
        output.extend_from_slice(&current_phrase);

        if let Some(previous) = previous_code {
            if next_code < dictionary_size {
                prefix[next_code] = u16::try_from(previous)
                    .map_err(|_| format!("ARC {method} dictionary prefix exceeds code range"))?;
                suffix[next_code] = current_phrase[0];
                next_code += 1;
            }
        }
        previous_code = Some(code);
        previous_phrase = current_phrase;
    }
    if clear_requires_literal {
        return Err(format!(
            "ARC {method} CLEAR code is missing its reset literal"
        ));
    }
    // Method 8's output still goes through RLE90, so its size is only an upper bound here;
    // the caller checks the final size.
    if output.len() != expected && method != "method 8" {
        return Err(format!(
            "ARC {method} output length mismatch: expected {expected}, got {}",
            output.len()
        ));
    }
    Ok(output)
}

fn dynamic_lzw_expand(
    mut code: usize,
    prefix: &[u16],
    suffix: &[u8],
    next_code: usize,
    reversed: &mut Vec<u8>,
    method: &str,
) -> Result<(), String> {
    reversed.clear();
    for _ in 0..prefix.len() {
        if code >= next_code || code >= prefix.len() {
            return Err(format!(
                "ARC {method} dictionary chain references an undefined code"
            ));
        }
        if code < 256 {
            reversed.push(code as u8);
            return Ok(());
        }
        reversed.push(suffix[code]);
        code = usize::from(prefix[code]);
    }
    Err(format!(
        "ARC {method} dictionary prefix cycle or overlong string"
    ))
}

fn decode_crunch(input: &[u8], expected: usize, fast_hash: bool) -> Result<Vec<u8>, String> {
    let mut entries = vec![Crunch5Entry::EMPTY; CRUNCH5_DICTIONARY_SIZE];
    let mut entry_count = 0usize;
    for byte in 0..=u8::MAX {
        if crunch_insert(
            &mut entries,
            CRUNCH5_NO_PREFIX,
            byte,
            &mut entry_count,
            fast_hash,
        )
        .is_none()
        {
            return Err("ARC method 5 initial dictionary could not be built".into());
        }
    }

    let mut output = Vec::with_capacity(expected.min(64 * 1024));
    if input.is_empty() {
        return Ok(output);
    }
    if input.len() < 2 {
        return Err("truncated ARC method 5 12-bit code".into());
    }
    let mut cursor = 0usize;
    let mut low_nibble = None;
    let mut read_code = || -> Option<u16> {
        if let Some(low) = low_nibble.take() {
            let last = *input.get(cursor)?;
            cursor += 1;
            return Some((u16::from(low) << 8) | u16::from(last));
        }
        let first = *input.get(cursor)?;
        let second = *input.get(cursor + 1)?;
        cursor += 2;
        low_nibble = Some(second & 0x0f);
        Some((u16::from(first) << 4) | u16::from(second >> 4))
    };

    let first_code = usize::from(read_code().ok_or("truncated ARC method 5 first code")?);
    if !entries[first_code].used || entries[first_code].prefix != CRUNCH5_NO_PREFIX {
        return Err("ARC method 5 first code is not an initialized literal".into());
    }
    let mut previous_code = u16::try_from(first_code).map_err(|_| "invalid ARC method 5 code")?;
    let mut previous_phrase = Vec::with_capacity(256);
    let mut previous_first = crunch5_expand(&entries, first_code, &mut previous_phrase)?;
    for &byte in &previous_phrase {
        push_bounded(&mut output, byte, 1, expected)?;
    }

    while let Some(code) = read_code() {
        let code_index = usize::from(code);
        let mut phrase = Vec::with_capacity(256);
        let first = if code_index < CRUNCH5_DICTIONARY_SIZE && entries[code_index].used {
            crunch5_expand(&entries, code_index, &mut phrase)?
        } else {
            let next_slot =
                crunch_insertion_slot(&entries, previous_code, previous_first, fast_hash)
                    .ok_or("ARC method 5 references an undefined dictionary code")?;
            if code_index != next_slot {
                return Err("ARC method 5 references an undefined dictionary code".into());
            }
            phrase.extend_from_slice(&previous_phrase);
            phrase.push(previous_first);
            previous_first
        };
        for &byte in &phrase {
            push_bounded(&mut output, byte, 1, expected)?;
        }
        let _ = crunch_insert(
            &mut entries,
            previous_code,
            first,
            &mut entry_count,
            fast_hash,
        );
        previous_code = code;
        previous_phrase = phrase;
        previous_first = first;
    }
    if cursor < input.len() && input.len() - cursor == 1 {
        return Err("trailing partial ARC method 5 12-bit code".into());
    }
    Ok(output)
}

/// Like [`decode_rle90`], but stops quietly once `expected` bytes are out (for streams
/// whose end is only implied by the size, where padding may decode to extra symbols).
pub(crate) fn decode_rle90_upto(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(expected.min(PREALLOC));
    let mut cursor = 0usize;
    while cursor < input.len() && output.len() < expected {
        let byte = input[cursor];
        cursor += 1;
        let (value, count) = if byte != 0x90 {
            (byte, 1)
        } else {
            let count = *input.get(cursor).ok_or("truncated ARC RLE90 escape")?;
            cursor += 1;
            if count == 0 {
                (0x90, 1)
            } else {
                let previous = *output
                    .last()
                    .ok_or("ARC RLE90 repeat has no preceding byte")?;
                (previous, usize::from(count - 1))
            }
        };
        let end = (output.len() + count).min(expected);
        output.resize(end, value);
    }
    Ok(output)
}

pub(crate) fn decode_rle90(input: &[u8], expected: usize) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(expected.min(PREALLOC));
    let mut cursor = 0usize;
    while cursor < input.len() {
        let byte = input[cursor];
        cursor += 1;
        if byte != 0x90 {
            push_bounded(&mut output, byte, 1, expected)?;
            continue;
        }
        let count = *input.get(cursor).ok_or("truncated ARC RLE90 escape")?;
        cursor += 1;
        if count == 0 {
            push_bounded(&mut output, 0x90, 1, expected)?;
        } else {
            let previous = *output
                .last()
                .ok_or("ARC RLE90 repeat has no preceding byte")?;
            push_bounded(&mut output, previous, usize::from(count - 1), expected)?;
        }
    }
    Ok(output)
}

#[derive(Clone, Copy)]
struct SqueezeNode {
    child: [i16; 2],
}

pub(crate) fn decode_squeeze(input: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    const EOF_SYMBOL: i16 = 256;
    let node_count = usize::from(u16::from_le_bytes([
        *input.first().ok_or("truncated ARC squeeze tree")?,
        *input.get(1).ok_or("truncated ARC squeeze tree")?,
    ]));
    if node_count > 256 {
        return Err("ARC squeeze tree declares too many nodes".into());
    }
    let tree_end = 2usize
        .checked_add(
            node_count
                .checked_mul(4)
                .ok_or("ARC squeeze tree size overflow")?,
        )
        .ok_or("ARC squeeze tree size overflow")?;
    let tree = input.get(..tree_end).ok_or("truncated ARC squeeze tree")?;
    if node_count == 0 {
        if input.len() != 2 {
            return Err("ARC empty squeeze tree has trailing coded bytes".into());
        }
        return Ok(Vec::new());
    }
    let mut nodes = Vec::with_capacity(node_count);
    for index in 0..node_count {
        let offset = 2 + index * 4;
        nodes.push(SqueezeNode {
            child: [
                i16::from_le_bytes([tree[offset], tree[offset + 1]]),
                i16::from_le_bytes([tree[offset + 2], tree[offset + 3]]),
            ],
        });
    }
    for node in &nodes {
        for &child in &node.child {
            if child >= 0 {
                if usize::try_from(child).map_or(true, |index| index >= node_count) {
                    return Err("ARC squeeze tree branch is out of range".into());
                }
            } else if child < -(EOF_SYMBOL + 1) {
                return Err("ARC squeeze tree leaf is out of range".into());
            }
        }
    }

    let coded = input
        .get(tree_end..)
        .ok_or("truncated ARC squeeze bitstream")?;
    let bit_limit = coded.len().saturating_mul(8);
    let mut bit_cursor = 0usize;
    let mut output = Vec::with_capacity(max_output.min(64 * 1024));
    loop {
        let mut node_index = 0usize;
        let mut depth = 0usize;
        let symbol = loop {
            if bit_cursor >= bit_limit {
                // ARC 5.21 for Unix ends squeezed data without the end code; the caller
                // stops at the declared size and checks the CRC.
                return Ok(output);
            }
            let bit = usize::from((coded[bit_cursor / 8] >> (bit_cursor % 8)) & 1);
            bit_cursor += 1;
            depth += 1;
            if depth > node_count {
                return Err("ARC squeeze tree contains a cycle".into());
            }
            let child = nodes[node_index].child[bit];
            if child < 0 {
                break child
                    .checked_neg()
                    .and_then(|value| value.checked_sub(1))
                    .ok_or("invalid ARC squeeze leaf")?;
            }
            node_index = usize::try_from(child).map_err(|_| "invalid ARC squeeze branch")?;
        };
        if symbol == EOF_SYMBOL {
            break;
        }
        if output.len() >= max_output {
            return Err("ARC squeeze intermediate output exceeds bound".into());
        }
        output.push(u8::try_from(symbol).map_err(|_| "invalid ARC squeeze symbol")?);
    }
    if bit_cursor.div_ceil(8) != coded.len() {
        return Err("ARC squeeze stream has trailing bytes after its end code".into());
    }
    Ok(output)
}

pub(crate) fn push_bounded(
    output: &mut Vec<u8>,
    byte: u8,
    count: usize,
    expected: usize,
) -> Result<(), String> {
    let end = output
        .len()
        .checked_add(count)
        .ok_or("ARC output length overflow")?;
    if end > expected {
        return Err("ARC decoded output exceeds declared size".into());
    }
    output.resize(end, byte);
    Ok(())
}
