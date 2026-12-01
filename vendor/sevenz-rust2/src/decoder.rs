use std::{io, io::Read};

use baler_codec_lzma::{Lzma2Reader, ParallelReader as Lzma2ReaderMt};
#[cfg(feature = "bzip2")]
use bzip2::read::BzDecoder;
#[cfg(feature = "deflate")]
use flate2::bufread::DeflateDecoder;
use lzma_rust2::{
    LzmaReader,
    filter::{bcj::BcjReader, delta::DeltaReader},
    lzma_get_memory_usage_by_props, lzma2_get_memory_usage,
};
#[cfg(feature = "ppmd")]
use ppmd_rust::{
    PPMD7_MAX_MEM_SIZE, PPMD7_MAX_ORDER, PPMD7_MIN_MEM_SIZE, PPMD7_MIN_ORDER, Ppmd7Decoder,
};

#[cfg(feature = "brotli")]
use crate::codec::brotli::BrotliDecoder;
#[cfg(feature = "lz4")]
use crate::codec::lz4::Lz4Decoder;
#[cfg(feature = "aes256")]
use crate::encryption::Aes256Sha256Decoder;
use crate::{ByteReader, Password, archive::EncoderMethod, block::Coder, error::Error};

#[cfg(any(feature = "ppmd", feature = "aes256"))]
pub struct OutputBoundReader<R> {
    inner: R,
    remaining: u64,
}

#[cfg(any(feature = "ppmd", feature = "aes256"))]
impl<R> OutputBoundReader<R> {
    fn new(inner: R, remaining: u64) -> Self {
        Self { inner, remaining }
    }
}

#[cfg(any(feature = "ppmd", feature = "aes256"))]
impl<R: Read> Read for OutputBoundReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let bound = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let size = self.inner.read(&mut buf[..bound])?;
        self.remaining -= size as u64;
        Ok(size)
    }
}

/// baler: 7-Zip's Swap2/Swap4 filters reverse the bytes of each 2- or 4-byte word; a
/// trailing partial word passes through unchanged.
pub struct SwapReader<R> {
    inner: R,
    width: usize,
    /// Input bytes of an incomplete word, carried to the next read.
    carry: [u8; 4],
    carried: usize,
    /// Swapped bytes not yet returned (when the caller's buffer is smaller than a word).
    staged: [u8; 4],
    staged_pos: usize,
    staged_len: usize,
}

impl<R> SwapReader<R> {
    fn new(inner: R, width: usize) -> Self {
        Self {
            inner,
            width,
            carry: [0; 4],
            carried: 0,
            staged: [0; 4],
            staged_pos: 0,
            staged_len: 0,
        }
    }
}

impl<R: Read> Read for SwapReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.staged_pos < self.staged_len {
            let n = buf.len().min(self.staged_len - self.staged_pos);
            buf[..n].copy_from_slice(&self.staged[self.staged_pos..self.staged_pos + n]);
            self.staged_pos += n;
            return Ok(n);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if buf.len() < self.width {
            // Too small for a whole word: swap one into the staging area.
            let mut word = [0; 4];
            let n = self.read(&mut word[..self.width])?;
            if n == 0 {
                return Ok(0);
            }
            self.staged = word;
            self.staged_pos = 0;
            self.staged_len = n;
            return self.read(buf);
        }
        loop {
            let have = self.carried;
            buf[..have].copy_from_slice(&self.carry[..have]);
            let n = self.inner.read(&mut buf[have..])?;
            if n == 0 {
                // End of input: the partial tail is not swapped.
                self.carried = 0;
                return Ok(have);
            }
            let total = have + n;
            let whole = total - total % self.width;
            self.carried = total - whole;
            self.carry[..self.carried].copy_from_slice(&buf[whole..total]);
            for word in buf[..whole].chunks_exact_mut(self.width) {
                word.reverse();
            }
            if whole > 0 {
                return Ok(whole);
            }
        }
    }
}

pub enum Decoder<R: Read> {
    Copy(R),
    Lzma(Box<LzmaReader<R>>),
    Lzma2(Box<Lzma2Reader<R>>),
    Lzma2Mt(Box<Lzma2ReaderMt<R>>),
    #[cfg(feature = "ppmd")]
    Ppmd(Box<OutputBoundReader<Ppmd7Decoder<R>>>),
    Bcj(BcjReader<R>),
    Delta(DeltaReader<R>),
    Swap(SwapReader<R>),
    #[cfg(feature = "brotli")]
    Brotli(Box<BrotliDecoder<R>>),
    #[cfg(feature = "bzip2")]
    Bzip2(BzDecoder<R>),
    #[cfg(feature = "deflate")]
    Deflate(DeflateDecoder<std::io::BufReader<R>>),
    #[cfg(feature = "lz4")]
    Lz4(Lz4Decoder<R>),
    #[cfg(feature = "zstd")]
    Zstd(zstd::Decoder<'static, std::io::BufReader<R>>),
    #[cfg(feature = "baler-zstd")]
    BalerZstd(Box<baler_codec_zstd::FrameReader<std::io::BufReader<R>>>),
    #[cfg(feature = "deflate64")]
    Deflate64(Box<deflate64::Deflate64Decoder<std::io::BufReader<R>>>),
    #[cfg(feature = "aes256")]
    Aes256Sha256(Box<OutputBoundReader<Aes256Sha256Decoder<R>>>),
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Decoder::Copy(r) => r.read(buf),
            Decoder::Lzma(r) => r.read(buf),
            Decoder::Lzma2(r) => r.read(buf),
            Decoder::Lzma2Mt(r) => r.read(buf),
            #[cfg(feature = "ppmd")]
            Decoder::Ppmd(r) => r.read(buf),
            Decoder::Bcj(r) => r.read(buf),
            Decoder::Delta(r) => r.read(buf),
            Decoder::Swap(r) => r.read(buf),
            #[cfg(feature = "brotli")]
            Decoder::Brotli(r) => r.read(buf),
            #[cfg(feature = "bzip2")]
            Decoder::Bzip2(r) => r.read(buf),
            #[cfg(feature = "deflate")]
            Decoder::Deflate(r) => r.read(buf),
            #[cfg(feature = "lz4")]
            Decoder::Lz4(r) => r.read(buf),
            #[cfg(feature = "zstd")]
            Decoder::Zstd(r) => r.read(buf),
            #[cfg(feature = "baler-zstd")]
            Decoder::BalerZstd(r) => r.read(buf),
            #[cfg(feature = "deflate64")]
            Decoder::Deflate64(r) => r.read(buf),
            #[cfg(feature = "aes256")]
            Decoder::Aes256Sha256(r) => r.read(buf),
        }
    }
}

pub fn add_decoder<I: Read>(
    input: I,
    uncompressed_len: u64,
    coder: &Coder,
    #[allow(unused)] password: &Password,
    max_mem_limit_kb: usize,
    threads: u32,
) -> Result<Decoder<I>, Error> {
    let method = EncoderMethod::by_id(coder.encoder_method_id());
    let method = if let Some(m) = method {
        m
    } else {
        let id = coder.encoder_method_id();
        // The `Debug` text of a byte slice holds at most 5 bytes for each byte and 2 brackets.
        return Err(unsupported_method(5 * id.len() + 2, format_args!("{id:?}")));
    };
    match method.id() {
        EncoderMethod::ID_COPY => Ok(Decoder::Copy(input)),
        EncoderMethod::ID_LZMA => {
            // Validate the length before touching the properties: `get_lzma_dic_size`
            // slices `[1..5]`, which would panic on an attacker-supplied short field.
            if coder.properties.len() < 5 {
                return Err(Error::Other("LZMA properties too short".into()));
            }
            let dict_size = get_lzma_dic_size(coder)?;
            let props = coder.properties[0];
            let mem_size = lzma_get_memory_usage_by_props(dict_size, props)
                .map_err(|e| Error::bad_password(e, !password.is_empty()))?
                as usize;
            if mem_size > max_mem_limit_kb {
                return Err(Error::MaxMemLimited {
                    max_kb: max_mem_limit_kb,
                    actaul_kb: mem_size,
                });
            }
            let mut lz =
                LzmaReader::new_with_props(input, uncompressed_len, props, dict_size, None)
                    .map_err(|e| Error::bad_password(e, !password.is_empty()))?;
            // Raw 7z LZMA commonly omits an end marker, so its declared size is
            // required for termination. Do not merely trust it: require the
            // range coder to be in a valid terminal state at that boundary.
            lz.set_relaxed_end_condition(false);
            // Expose recovered output to entry callbacks. Consumers must read
            // through block completion to observe deferred decode errors.
            lz.set_defer_errors(true);
            Ok(Decoder::Lzma(Box::new(lz)))
        }
        EncoderMethod::ID_LZMA2 => {
            let dic_size = get_lzma2_dic_size(coder)?;
            let mem_size = lzma2_get_memory_usage(dic_size) as usize;
            if mem_size > max_mem_limit_kb {
                return Err(Error::MaxMemLimited {
                    max_kb: max_mem_limit_kb,
                    actaul_kb: mem_size,
                });
            }

            // baler: LZMA2 decodes through `baler-codec-lzma`.
            let lz = match std::num::NonZeroUsize::new(threads as usize).filter(|t| t.get() > 1) {
                None => Decoder::Lzma2(Box::new(Lzma2Reader::new(input, dic_size))),
                Some(t) => Decoder::Lzma2Mt(Box::new(Lzma2ReaderMt::new(input, dic_size, t))),
            };

            Ok(lz)
        }
        #[cfg(feature = "ppmd")]
        EncoderMethod::ID_PPMD => {
            let (order, memory_size) = get_ppmd_order_memory_size(coder, max_mem_limit_kb)?;
            let ppmd = Ppmd7Decoder::new(input, order, memory_size).map_err(ppmd_error)?;
            // PPMd7 streams may omit an end marker and therefore intrinsically
            // require the folder size for framing. CRC and block validation
            // still verify that boundary; policy limits never use this value.
            Ok(Decoder::Ppmd(Box::new(OutputBoundReader::new(
                ppmd,
                uncompressed_len,
            ))))
        }
        #[cfg(feature = "brotli")]
        EncoderMethod::ID_BROTLI => {
            let de = BrotliDecoder::new(input, 4096)?;
            Ok(Decoder::Brotli(Box::new(de)))
        }
        #[cfg(feature = "bzip2")]
        EncoderMethod::ID_BZIP2 => {
            let de = BzDecoder::new(input);
            Ok(Decoder::Bzip2(de))
        }
        #[cfg(feature = "deflate")]
        EncoderMethod::ID_DEFLATE => {
            let buf_read = std::io::BufReader::new(input);
            let de = DeflateDecoder::new(buf_read);
            Ok(Decoder::Deflate(de))
        }
        #[cfg(feature = "lz4")]
        EncoderMethod::ID_LZ4 => {
            let de = Lz4Decoder::new(input)?;
            Ok(Decoder::Lz4(de))
        }
        #[cfg(feature = "zstd")]
        EncoderMethod::ID_ZSTD => {
            let zs = zstd::Decoder::new(input)?;
            Ok(Decoder::Zstd(zs))
        }
        // baler: 7-Zip ZS's coder holds plain zstd frames; its properties only name the
        // encoder version and level.
        #[cfg(all(feature = "baler-zstd", not(feature = "zstd")))]
        EncoderMethod::ID_ZSTD => Ok(Decoder::BalerZstd(Box::new(
            baler_codec_zstd::FrameReader::new(std::io::BufReader::with_capacity(64 << 10, input)),
        ))),
        #[cfg(feature = "deflate64")]
        EncoderMethod::ID_DEFLATE64 => Ok(Decoder::Deflate64(Box::new(
            deflate64::Deflate64Decoder::new(input),
        ))),
        EncoderMethod::ID_BCJ_X86 => {
            let de = BcjReader::new_x86(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_ARM => {
            let de = BcjReader::new_arm(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_ARM64 => {
            let de = BcjReader::new_arm64(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_ARM_THUMB => {
            let de = BcjReader::new_arm_thumb(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_PPC => {
            let de = BcjReader::new_ppc(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_IA64 => {
            let de = BcjReader::new_ia64(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_SPARC => {
            let de = BcjReader::new_sparc(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_RISCV => {
            let de = BcjReader::new_riscv(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_DELTA => {
            // The distance is `properties[0] + 1` in the range 1..=256. Widen to `usize`
            // before the `+1` so a property byte of `0xFF` yields 256, not 0 (a `u8`
            // `wrapping_add` would wrap to a zero distance and mis-decode / divide by zero).
            let d = coder.properties.first().map_or(1, |b| *b as usize + 1);
            let de = DeltaReader::new(input, d);
            Ok(Decoder::Delta(de))
        }
        EncoderMethod::ID_SWAP2 => Ok(Decoder::Swap(SwapReader::new(input, 2))),
        EncoderMethod::ID_SWAP4 => Ok(Decoder::Swap(SwapReader::new(input, 4))),
        #[cfg(feature = "aes256")]
        EncoderMethod::ID_AES256_SHA256 => {
            if password.is_empty() {
                return Err(Error::PasswordRequired);
            }
            let de = Aes256Sha256Decoder::new(input, &coder.properties, password)?;
            Ok(Decoder::Aes256Sha256(Box::new(OutputBoundReader::new(
                de,
                uncompressed_len,
            ))))
        }
        _ => Err(unsupported_method(
            method.name().len(),
            format_args!("{}", method.name()),
        )),
    }
}

/// Returns an unsupported method error with a `text` of at most `max_len` bytes that names the
/// method or its id. The text is allocated with fallible allocation and is empty when memory is
/// exhausted.
fn unsupported_method(max_len: usize, text: std::fmt::Arguments) -> Error {
    let mut name = String::new();
    if name.try_reserve_exact(max_len).is_ok() {
        let _ = std::fmt::Write::write_fmt(&mut name, text);
    }
    Error::UnsupportedCompressionMethod(name)
}

/// Converts a PPMd error into the crate error without allocation. Memory can be exhausted when
/// the model memory is refused, and an error must not allocate.
#[cfg(feature = "ppmd")]
fn ppmd_error(err: ppmd_rust::Error) -> Error {
    match err {
        ppmd_rust::Error::RangeDecoderInitialization => {
            Error::other("Could not initialize the range decoder")
        }
        ppmd_rust::Error::InvalidParameter => Error::other("Wrong PPMd parameter"),
        ppmd_rust::Error::IoError(err) => err.into(),
        ppmd_rust::Error::MemoryAllocation => Error::other("cannot allocate the PPMd memory"),
    }
}

#[cfg(feature = "ppmd")]
fn get_ppmd_order_memory_size(coder: &Coder, max_mem_limit_kb: usize) -> Result<(u32, u32), Error> {
    if coder.properties.len() < 5 {
        return Err(Error::other("PPMD properties too short"));
    }
    let order = coder.properties[0] as u32;
    let memory_size = u32::from_le_bytes([
        coder.properties[1],
        coder.properties[2],
        coder.properties[3],
        coder.properties[4],
    ]);

    if order < PPMD7_MIN_ORDER {
        return Err(Error::other("PPMD order smaller than PPMD7_MIN_ORDER"));
    }

    if order > PPMD7_MAX_ORDER {
        return Err(Error::other("PPMD order larger than PPMD7_MAX_ORDER"));
    }

    if memory_size < PPMD7_MIN_MEM_SIZE {
        return Err(Error::other(
            "PPMD memory size smaller than PPMD7_MIN_MEM_SIZE",
        ));
    }

    if memory_size > PPMD7_MAX_MEM_SIZE {
        return Err(Error::other(
            "PPMD memory size larger than PPMD7_MAX_MEM_SIZE",
        ));
    }

    let memory_size_kb = memory_size.div_ceil(1024) as usize;
    if memory_size_kb > max_mem_limit_kb {
        return Err(Error::MaxMemLimited {
            max_kb: max_mem_limit_kb,
            actaul_kb: memory_size_kb,
        });
    }

    Ok((order, memory_size))
}

fn get_lzma2_dic_size(coder: &Coder) -> Result<u32, Error> {
    if coder.properties.is_empty() {
        return Err(Error::other("LZMA2 properties too short"));
    }
    let dict_size_bits = 0xFF & coder.properties[0] as u32;
    if (dict_size_bits & (!0x3F)) != 0 {
        return Err(Error::other("Unsupported LZMA2 property bits"));
    }
    if dict_size_bits > 40 {
        return Err(Error::other("Dictionary larger than 4GiB maximum size"));
    }
    if dict_size_bits == 40 {
        return Ok(0xFFFFFFFF);
    }
    let size = (2 | (dict_size_bits & 0x1)) << (dict_size_bits / 2 + 11);
    Ok(size)
}

fn get_lzma_dic_size(coder: &Coder) -> io::Result<u32> {
    let mut props = &coder.properties[1..5];
    props.read_u32()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn coder(method: &[u8], properties: Vec<u8>) -> Coder {
        let mut coder = Coder::default();
        coder.id_size = method.len();
        coder.decompression_method_id_mut().copy_from_slice(method);
        coder.properties = properties;
        coder
    }

    #[test]
    fn lzma_dictionary_is_checked_before_decoder_allocation() {
        let coder = coder(EncoderMethod::ID_LZMA, vec![93, 0, 0, 0, 0x10]);
        let result = add_decoder(
            Cursor::new(Vec::<u8>::new()),
            1,
            &coder,
            &Password::empty(),
            1024,
            1,
        );
        assert!(matches!(result, Err(Error::MaxMemLimited { .. })));
    }

    #[test]
    fn lzma2_dictionary_is_checked_before_decoder_allocation() {
        let coder = coder(EncoderMethod::ID_LZMA2, vec![40]);
        let result = add_decoder(
            Cursor::new(Vec::<u8>::new()),
            1,
            &coder,
            &Password::empty(),
            1024,
            1,
        );
        assert!(matches!(result, Err(Error::MaxMemLimited { .. })));
    }

    #[cfg(feature = "ppmd")]
    #[test]
    fn ppmd_byte_size_is_compared_to_kibibyte_limit() {
        let coder = coder(
            EncoderMethod::ID_PPMD,
            [6u8]
                .into_iter()
                .chain((2u32 << 20).to_le_bytes())
                .collect(),
        );
        assert!(matches!(
            get_ppmd_order_memory_size(&coder, 1024),
            Err(Error::MaxMemLimited { .. })
        ));
        assert!(get_ppmd_order_memory_size(&coder, 2048).is_ok());
    }

    #[cfg(feature = "compress")]
    #[test]
    fn raw_lzma_accepts_optional_end_marker_and_defers_size_errors() {
        use std::io::Write;

        use lzma_rust2::{LzmaOptions, LzmaWriter};

        let data = b"scanner must receive content before a malformed ending".repeat(100);
        let options = LzmaOptions::with_preset(6);
        let mut properties = vec![options.get_props()];
        properties.extend_from_slice(&options.dict_size.to_le_bytes());
        let coder = coder(EncoderMethod::ID_LZMA, properties);
        for marker in [false, true] {
            let mut writer =
                LzmaWriter::new(Vec::new(), &options, false, marker, Some(data.len() as u64))
                    .unwrap();
            writer.write_all(&data).unwrap();
            let compressed = writer.finish().unwrap();
            let mut decoder = add_decoder(
                &compressed[..],
                data.len() as u64,
                &coder,
                &Password::empty(),
                usize::MAX,
                1,
            )
            .unwrap();
            let mut output = Vec::new();
            decoder.read_to_end(&mut output).unwrap();
            assert_eq!(output, data);

            let declared_size = data.len() - 50;
            let mut decoder = add_decoder(
                &compressed[..],
                declared_size as u64,
                &coder,
                &Password::empty(),
                usize::MAX,
                1,
            )
            .unwrap();
            let mut output = vec![0; declared_size];
            decoder.read_exact(&mut output).unwrap();
            assert_eq!(output, data[..declared_size]);
            assert!(decoder.read(&mut [0]).is_err());
        }
    }
}
