use std::io::{self, Read, Seek, SeekFrom, Write};

/// Progress sink shared across worker threads. All methods must be cheap.
pub trait Progress: Send + Sync {
    /// Total bytes [`Progress::advance`] is expected to reach, once known.
    fn set_total(&self, _bytes: u64) {}
    /// Bytes of primary input consumed (compressed bytes when extracting, source bytes when creating).
    fn advance(&self, _bytes: u64) {}
    /// A non-fatal problem worth telling the user about.
    fn warn(&self, _message: &str) {}
    /// The entry now being processed, once per entry (extract and test).
    fn entry(&self, _path: &str) {}
    /// Bytes of output produced (compressed bytes when creating). Called in batches as
    /// buffered output reaches the file, not per byte; the calls add up to the output's
    /// size (rewrites after a seek back are not counted twice).
    fn written(&self, _bytes: u64) {}
    /// Whether an early [`Progress::set_total`] is shown to anyone. `false` lets `create`
    /// skip the extra metadata walk that finds the total before compression gets there.
    fn wants_total(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoProgress;

impl Progress for NoProgress {
    fn wants_total(&self) -> bool {
        false
    }
}

/// Reports every byte read through it.
pub struct Counted<'p, R> {
    inner: R,
    progress: &'p dyn Progress,
}

impl<'p, R> Counted<'p, R> {
    pub fn new(inner: R, progress: &'p dyn Progress) -> Self {
        Self { inner, progress }
    }
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.advance(n as u64);
        Ok(n)
    }
}

/// Reports output growth through [`Progress::written`]: bytes past the furthest point
/// written so far, so headers patched after a seek back count once. Put it under the
/// output's buffer, so it sees few, large writes.
pub struct Written<'p, W> {
    inner: W,
    progress: &'p dyn Progress,
    pos: u64,
    end: u64,
}

impl<'p, W> Written<'p, W> {
    pub fn new(inner: W, progress: &'p dyn Progress) -> Self {
        Self {
            inner,
            progress,
            pos: 0,
            end: 0,
        }
    }
}

impl<W: Write> Write for Written<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.pos += n as u64;
        if self.pos > self.end {
            self.progress.written(self.pos - self.end);
            self.end = self.pos;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Seek> Seek for Written<'_, W> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = self.inner.seek(pos)?;
        Ok(self.pos)
    }
}

impl<W> std::fmt::Debug for Written<'_, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Written")
    }
}

impl<R> std::fmt::Debug for Counted<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Counted")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use super::*;

    #[derive(Default)]
    struct Sum(AtomicU64, AtomicU64);

    impl Progress for Sum {
        fn written(&self, bytes: u64) {
            self.0.fetch_add(bytes, Relaxed);
            self.1.fetch_add(1, Relaxed);
        }
    }

    #[test]
    fn written_counts_growth_once() {
        let sum = Sum::default();
        let mut out = Written::new(io::Cursor::new(Vec::new()), &sum);
        out.write_all(&[1; 100]).unwrap();
        // Patch a header, then carry on past the end.
        out.seek(SeekFrom::Start(10)).unwrap();
        out.write_all(&[2; 20]).unwrap();
        out.seek(SeekFrom::End(0)).unwrap();
        out.write_all(&[3; 50]).unwrap();
        // A write that straddles the old end counts only its new part.
        out.seek(SeekFrom::Start(140)).unwrap();
        out.write_all(&[4; 30]).unwrap();
        assert_eq!(sum.0.load(Relaxed), 170);
        assert_eq!(sum.0.load(Relaxed), out.inner.get_ref().len() as u64);
        assert_eq!(sum.1.load(Relaxed), 3);
    }
}
