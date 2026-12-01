# Local patches

This is the MIT-licensed `compcol` 0.6.11 source release, vendored because
the CAB container needs to signal an LZX 32-KiB frame boundary to the codec.
The upstream public streaming API does not expose that state transition.

The local LZX changes are narrowly scoped to framed streaming. The decoder now
retains a partial 32-KiB E8 frame when an input slice ends, instead of draining
and clearing it early; `align_cab_frame` validates that a full frame has been
drained, aligns the LZX word stream, and reports whether it consumed one
look-ahead byte. CAB code calls it only at checked output-frame boundaries
after all CFDATA checksums and lengths have been validated. Other codecs are
unchanged.

Upstream: <https://github.com/KarpelesLab/compcol>.

## LZX decoder fixes (baler)

Found with a test LZX compressor whose cabinets cabextract (libmspack) decodes
(`crates/formats/cab/tests/lzx_frames.rs`); behaviour checked against
libmspack's `lzxd.c` and wimlib, no code copied. Real-world multi-frame CAB
folders (for example the 7-Zip MSI's `product.cab`, LZX:21) failed with
"invalid Huffman code lengths" or "encoded stream is corrupt":

- Pretree code 19 (run of 4-5 equal lengths) now gives the whole run one
  value, derived from the previous length of the run's first symbol. The old
  per-symbol delta only agreed for a stream's first trees (previous lengths all
  zero), so the first later block that used code 19 built a broken tree.
- A match that ends exactly on a 32-KiB frame boundary now yields; the decoder
  used to decode the next symbol into the full frame before the CAB frame
  realignment, reading padding bits as code.
- The E8 translation uses the position of the 0xE8 byte (it was off by one),
  and runs exactly once per frame from `drain_frame`, so frames completed
  inside uncompressed blocks are filtered too.
- Uncompressed blocks: the header is followed by 1-16 padding bits (a whole
  word when already aligned), odd-length blocks drop their pad byte, and a frame
  may end between the two bytes of a word.
- Zero and code-19 runs that overrun a pass write into the following lengths of
  the same table and are dropped beyond it, as in the reference decoders.
- The LZX Huffman decoder decodes a short code when fewer than `max_length` bits
  remain; WIM no longer pads its chunks to work around that.
