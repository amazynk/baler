//! zlib (RFC 1950: `.zz`, `.zlib`, as written by `pigz -z` or `qpdf --zlib`) for baler, on
//! top of `flate2`'s pure-Rust zlib-rs backend.
//!
//! Its two-byte header is too weak a signature to sniff in arbitrary data, so the engine
//! only tries zlib for those names. The Adler-32 trailer is verified. Streams that need a
//! preset dictionary are refused.

use std::io::{self, BufRead, Read, Write};

use baler_codec_deflate::zlib_level;
use baler_core::{Codec, EncodeOptions, Encoder, Format, Result};
use flate2::{Compression, bufread::ZlibDecoder, write::ZlibEncoder};

#[derive(Debug, Clone, Copy, Default)]
pub struct Zlib;

impl Codec for Zlib {
    fn format(&self) -> Format {
        Format::Zlib
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(ZlibReader(ZlibDecoder::new(input))))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        Ok(Box::new(ZlibWriter(ZlibEncoder::new(
            output,
            Compression::new(zlib_level(opts.level)),
        ))))
    }
}

struct ZlibReader<R>(ZlibDecoder<R>);

impl<R: BufRead> Read for ZlibReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt zlib data: {e}"),
            ),
            _ => e,
        })
    }
}

struct ZlibWriter<'a>(ZlibEncoder<Box<dyn Encoder + 'a>>);

impl Write for ZlibWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Encoder for ZlibWriter<'_> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        self.0.finish()?.finish()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Cursor,
        sync::{Arc, Mutex},
    };

    use baler_core::Level;

    use super::*;

    const RAW: &[u8] = include_bytes!("../../compress/tests/data/test_C1.raw");

    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Encoder for Shared {
        fn finish(self: Box<Self>) -> io::Result<()> {
            Ok(())
        }
    }

    fn compress(data: &[u8], level: Level) -> Vec<u8> {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let opts = EncodeOptions {
            level,
            ..EncodeOptions::default()
        };
        let mut enc = Zlib.encoder(Box::new(Shared(buf.clone())), &opts).unwrap();
        enc.write_all(data).unwrap();
        enc.finish().unwrap();
        Arc::try_unwrap(buf).unwrap().into_inner().unwrap()
    }

    fn decode(data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Zlib.decoder(Box::new(Cursor::new(data.to_vec())))
            .map_err(io::Error::from)?
            .read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn decodes_python_zlib() {
        // `python3 -c 'import zlib,sys; sys.stdout.buffer.write(zlib.compress(b"hello hello hello"))'`
        let z = b"x\x9c\xcbH\xcd\xc9\xc9W\xc8@\x90\x00:.\x06}";
        assert!(Format::Zlib.plausible_header(z));
        assert_eq!(decode(z).unwrap(), b"hello hello hello");
    }

    #[test]
    fn round_trips() {
        for level in [Level::Fastest, Level::Best] {
            let z = compress(RAW, level);
            assert!(Format::Zlib.plausible_header(&z));
            assert_eq!(decode(&z).unwrap(), RAW);
        }
    }

    #[test]
    fn checks_the_trailer() {
        let mut z = compress(RAW, Level::Default);
        let n = z.len();
        z[n - 1] ^= 1;
        assert!(decode(&z).is_err());
        assert!(decode(&z[..n / 2]).is_err());
    }
}
