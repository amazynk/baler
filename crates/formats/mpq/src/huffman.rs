//! Storm's adaptive Huffman coder (compression mask `0x01`), ported from `StormLib`'s
//! `src/huffman/huff.cpp` (MIT, Copyright (c) 1999-2013 Ladislav Zezula): the tree build
//! from the per-type weight tables (types 0 to 8: sparse, binary, text, general, and the
//! ADPCM mono and stereo tables Blizzard's WAVE sectors use), the weight increments with
//! their rebalancing, and the escape for bytes not yet in the tree. The tree's items live in
//! one list sorted by weight, heaviest first; an item's two children are adjacent in it
//! (the heavier one first). `StormLib`'s quick-link cache is left out: it only speeds up
//! decoding.
//!
//! Every link is an index into one arena; bad input can only make the walk fail, never
//! index out of it.

#[path = "huffman_tables.rs"]
mod tables;

use tables::WEIGHTS;

const NONE: usize = usize::MAX;
const HEAD: usize = 0;
const END: u16 = 0x100;
const NEW: u16 = 0x101;
/// `HUFF_ITEM_COUNT`, plus the list head.
const MAX_ITEMS: usize = 515 + 1;

#[derive(Clone, Copy)]
struct Item {
    weight: u32,
    value: u16,
    parent: usize,
    child_lo: usize,
    /// Toward heavier items (the head's `prev` is the lightest item).
    prev: usize,
    /// Toward lighter items; `NONE` while not in the list.
    next: usize,
}

struct Tree {
    items: Vec<Item>,
    by_value: [usize; 0x102],
}

type Fail = &'static str;

impl Tree {
    fn new() -> Self {
        let head = Item {
            weight: 0,
            value: 0,
            parent: NONE,
            child_lo: NONE,
            prev: HEAD,
            next: HEAD,
        };
        let mut items = Vec::with_capacity(MAX_ITEMS);
        items.push(head);
        Self {
            items,
            by_value: [NONE; 0x102],
        }
    }

    /// `LinkTwoItems`: puts `b` right after `a`.
    fn link_after(&mut self, a: usize, b: usize) {
        let next = self.items[a].next;
        self.items[b].next = next;
        self.items[b].prev = self.items[next].prev;
        self.items[next].prev = b;
        self.items[a].next = b;
    }

    fn remove(&mut self, n: usize) {
        let (prev, next) = (self.items[n].prev, self.items[n].next);
        if next != NONE {
            self.items[prev].next = next;
            self.items[next].prev = prev;
            self.items[n].next = NONE;
            self.items[n].prev = NONE;
        }
    }

    /// `CreateNewItem`: at the front (`before == false`) or the back of the list.
    fn create(&mut self, value: u16, weight: u32, before: bool) -> Result<usize, Fail> {
        if self.items.len() >= MAX_ITEMS {
            return Err("too many Huffman tree items");
        }
        self.items.push(Item {
            weight,
            value,
            parent: NONE,
            child_lo: NONE,
            prev: NONE,
            next: NONE,
        });
        let n = self.items.len() - 1;
        if before {
            let prev = self.items[HEAD].prev;
            self.link_after(prev, n);
        } else {
            self.link_after(HEAD, n);
        }
        Ok(n)
    }

    /// `FindHigherOrEqualItem`: walking toward the front from `from`, the first item at
    /// least `weight` heavy, else the head.
    fn find_higher_or_equal(&self, mut from: usize, weight: u32) -> usize {
        if from == NONE {
            return HEAD;
        }
        while from != HEAD {
            if self.items[from].weight >= weight {
                return from;
            }
            from = self.items[from].prev;
        }
        HEAD
    }

    /// `FixupItemPosByWeight`.
    fn fixup(&mut self, n: usize, max: u32) -> u32 {
        if self.items[n].weight < max {
            let higher = self.find_higher_or_equal(self.items[HEAD].prev, self.items[n].weight);
            self.remove(n);
            self.link_after(higher, n);
            max
        } else {
            self.items[n].weight
        }
    }

    /// `BuildTree`.
    fn build(&mut self, weights: &[u8; 256]) -> Result<(), Fail> {
        let mut max = 0;
        for (value, &w) in weights.iter().enumerate() {
            if w != 0 {
                let n = self.create(value as u16, u32::from(w), false)?;
                self.by_value[value] = n;
                max = self.fixup(n, max);
            }
        }
        for value in [END, NEW] {
            self.by_value[usize::from(value)] = self.create(value, 1, true)?;
        }
        let mut lo = self.items[HEAD].prev;
        while lo != HEAD {
            let hi = self.items[lo].prev;
            if hi == HEAD {
                break;
            }
            let w = self.items[hi].weight + self.items[lo].weight;
            let n = self.create(0, w, false)?;
            self.items[lo].parent = n;
            self.items[hi].parent = n;
            self.items[n].child_lo = lo;
            max = self.fixup(n, max);
            lo = self.items[hi].prev;
        }
        Ok(())
    }

    /// `IncWeightsAndRebalance`.
    fn increment(&mut self, mut item: usize) -> Result<(), Fail> {
        while item != NONE {
            self.items[item].weight += 1;
            let w = self.items[item].weight;
            let higher = self.find_higher_or_equal(self.items[item].prev, w);
            let child_hi = self.items[higher].next;
            if child_hi != item {
                if child_hi == NONE || child_hi == HEAD {
                    return Err("broken Huffman tree");
                }
                self.remove(child_hi);
                self.link_after(item, child_hi);
                self.remove(item);
                self.link_after(higher, item);
                let (hi_parent, parent) = (self.items[child_hi].parent, self.items[item].parent);
                if hi_parent == NONE || parent == NONE {
                    return Err("broken Huffman tree");
                }
                let child_lo = self.items[hi_parent].child_lo;
                if self.items[parent].child_lo == item {
                    self.items[parent].child_lo = child_hi;
                }
                if child_lo == child_hi {
                    self.items[hi_parent].child_lo = item;
                }
                let parent = self.items[item].parent;
                self.items[item].parent = self.items[child_hi].parent;
                self.items[child_hi].parent = parent;
            }
            item = self.items[item].parent;
        }
        Ok(())
    }

    /// `InsertNewBranchAndRebalance`: the lightest item becomes the parent of itself and
    /// a new item for `value`.
    fn add_value(&mut self, value: u8) -> Result<(), Fail> {
        let last = self.items[HEAD].prev;
        if last == HEAD {
            return Err("broken Huffman tree");
        }
        let (old_value, old_weight) = (self.items[last].value, self.items[last].weight);
        let hi = self.create(old_value, old_weight, true)?;
        self.items[hi].parent = last;
        self.by_value[usize::from(old_value)] = hi;
        let lo = self.create(u16::from(value), 0, true)?;
        self.items[lo].parent = last;
        self.items[last].child_lo = lo;
        self.by_value[usize::from(value)] = lo;
        self.increment(lo)
    }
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
}

/// Decodes one stream, producing at most `limit` bytes.
pub(crate) fn decompress(input: &[u8], limit: usize) -> baler_core::Result<Vec<u8>> {
    let bad = |what: &str| baler_core::Error::corrupt(crate::NAME, what);
    let mut s = Bits {
        data: input,
        at: 0,
        buf: 0,
        cnt: 0,
    };
    let kind = s.bits(8).ok_or_else(|| bad("empty Huffman stream"))?;
    let weights = WEIGHTS
        .get((kind & 0x0f) as usize)
        .ok_or_else(|| bad("unknown Huffman compression type"))?;
    // Only type 0 itself (not 0x10 ...) counts every byte.
    let sparse = kind == 0;
    let mut t = Tree::new();
    t.build(weights).map_err(bad)?;
    let mut out = Vec::with_capacity(limit.min(1 << 16));
    loop {
        let mut n = t.items[HEAD].next;
        if n == HEAD {
            return Err(bad("empty Huffman tree"));
        }
        while t.items[n].child_lo != NONE {
            let lo = t.items[n].child_lo;
            let bit = s
                .bits(1)
                .ok_or_else(|| bad("Huffman stream is truncated"))?;
            n = if bit == 1 { t.items[lo].prev } else { lo };
            if n == NONE || n == HEAD {
                return Err(bad("broken Huffman tree"));
            }
        }
        let mut value = t.items[n].value;
        if value == END {
            break;
        }
        if value == NEW {
            let v = s
                .bits(8)
                .ok_or_else(|| bad("Huffman stream is truncated"))? as u8;
            t.add_value(v).map_err(bad)?;
            if !sparse {
                t.increment(t.by_value[usize::from(v)]).map_err(bad)?;
            }
            value = u16::from(v);
        }
        if out.len() >= limit {
            break;
        }
        out.push(value as u8);
        if sparse {
            t.increment(t.by_value[usize::from(value)]).map_err(bad)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (plain, output of `StormLib`'s own `THuffmannTree::Compress`, built from its
    /// `huff.cpp` for this test) for types 0-8.
    const STORMLIB_VECTORS: [(&str, &str); 9] = [
        (
            "00007400ffff0000ffffff130000ff00ff00000000ffff00ff00ffff0000ff00000000ffff680000ff1e00ff0000000000ffffffffffff0000ff0000ff00ff0094ff000000ff00ff00347cff000000ff",
            "00832e8cf2c4f6b5755f19da628f7e55dd6d8ed2db340dc6e78500",
        ),
        (
            "10131b0203032003122014ae1313130213ff040312000410011313ae03041300aeae00ff0101ae200000001013ae010110020310001302ff0410cf14ff01020402d4e5ae02e11220140412020200ae14",
            "01dadaec9765497ea4055ed7f55f47909f1334b0aeb02cac07c33700c0d2dd692b0c80f6cbdaadff085a56cb805ff8430b1cfec37ea44578feffe02546",
        ),
        (
            "6c6f726e696fde61610d6926610a72726973540a6e656c6c6ed4730a610d207361736561726c74736c742020690d6c726e736c73200a0d6f6f6918656c69726c0d6e726e6e690a69206c74696f65650a",
            "02f0b7bd7e39def7f615cf3dadad197b7642b859a6eee736fbed7907c40e5157836377d83dedffc53246823540db63ef759600d7cf3ce502",
        ),
        (
            "8b740104834040ffe58b7404ff850274247474908b740210046c831040010083242402ff24100490104074240401001024008b9090ff049b90838b040100900402040b8304016f02248b822402830474",
            "034eb62dc93044914eb684322727b29c3939c75bde126fd84b499213096f65bc2127963d9fecb24c58cd6692b3ec332b67a9922c3b3497b876939c64c99503",
        ),
        (
            "0b0107060b01050609030b0302be090204070608060701090000090a0006080707040b020a010676010001060906040902020907020b040403cebe050a010a010106070a050701030a04010905020006",
            "04a619a6882323baf81e7ec68decd98e5ddccc37b40dd7765de3c41ff224cdbf7c73f60d5bdb465a6465bf075cf804",
        ),
        (
            "05020a08010b070509050a0105090105080a0500040001f904010601080b0a040b0908040b090709030106030000020806840b0605070007ca03040701080200020809010604060100070b0408020600",
            "0563854cb18e34028d442387215de819f23b35ca31f498728fa9a64d6d8bacdc609b30b651a5ae3de5dd2be52933276abd91d4d8f36c024f",
        ),
        (
            "46024646450102010401004241020504a74500440245060542400506040044444442b7464505274100004241048c46014644050444f54004460142004502040645404646414402410640010105010104",
            "06b777909bcae8da299353082efc6c9faf20d9b66f0fa66d2715d1259b192f8f53b45dbdebb203560f7e57dc7acf9c99b215",
        ),
        (
            "0c42d10c140a0844040a4a424e4442440c024a4248484208020e0804424e130a4202040ef34e0e4a48080e48424a424a0c4a0c024e42480a4b08040c0c4c4e4a0c42040c4e4a0c4c0c4242040808a20a",
            "07bc4a89e64e535c7970cfb2b71eefb388966c1558d66913776dd07e9e373d244aebacc387b72dba110166b4c30bd80e23af0522df4ef4ba15",
        ),
        (
            "181418185e5e5e18da5497585e181e1c54485c18181c5cf3b3815454545c544818541854545850545c4854185054541e185e181e5c1e1a5e545c546314585c5414481448485f1ecc50481058485e4818",
            "089a6bedbdd751d126f17da9bc768660abb5b1796dbe25cf6684104bb0269a104589c54453429cf6da59c73cb1a4b51be3ca128e39c6b9dc64cd4cb150d8633d9903",
        ),
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn decodes_stormlib_output_of_every_type() {
        for (k, (plain, packed)) in STORMLIB_VECTORS.iter().enumerate() {
            let plain = unhex(plain);
            assert_eq!(
                decompress(&unhex(packed), plain.len()).unwrap(),
                plain,
                "type {k}"
            );
        }
    }

    #[test]
    fn every_type_builds_and_rejects_garbage() {
        for kind in 0..9u8 {
            let mut t = Tree::new();
            t.build(&WEIGHTS[usize::from(kind)]).unwrap();
            // Garbage never panics.
            let mut data = vec![kind];
            data.extend((0..300u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8));
            let _ = decompress(&data, 4096);
        }
        assert!(decompress(&[9, 0, 0], 10).is_err());
    }
}
