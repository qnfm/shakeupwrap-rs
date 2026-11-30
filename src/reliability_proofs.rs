use super::{permits, read_header, write_header, ChunkInput, KEY_SIZE, SALT_SIZE};
use std::cell::Cell;
use std::io::{self, Read, Write};

#[kani::proof]
fn permit_stock_exact() {
    let size: usize = kani::any();
    let mut stock = permits::initial(size);
    assert_eq!(stock.len(), size);
    // The reversed range's next state is 0..(size-1), so symbolic size
    // covers the initial and every intermediate stock, including exhaustion.
    assert_eq!(stock.next().is_some(), size > 0);
    assert_eq!(stock.len(), size.saturating_sub(1));
}

#[kani::proof]
#[kani::unwind(5)]
fn result_releases_only_after_write() {
    struct Sink {
        fail: bool,
        written: usize,
    }
    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.fail {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.written += data.len();
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let authenticated: bool = kani::any();
    let is_final: bool = kani::any();
    let mut sink = Sink {
        fail: kani::any(),
        written: 0,
    };
    let result = super::Res {
        index: kani::any(),
        is_final,
        permit: permits::initial(1).next().unwrap(),
        out: if authenticated { Ok(vec![0]) } else { Err(()) },
    };
    let retired = result.write_to(&mut sink);
    assert_eq!(retired.is_ok(), authenticated && !sink.fail);
    assert_eq!(
        retired.ok().flatten().is_some(),
        sink.written == 1 && !is_final
    );
}

struct CheckedReader<'a> {
    left: usize,
    count: &'a Cell<usize>,
    saw_zero: bool,
    max_read: usize,
}

impl Read for CheckedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(!self.saw_zero, "underlying reader called after EOF");
        let n = self.left.min(self.max_read).min(buf.len());
        self.left -= n;
        self.count.set(self.count.get() + n);
        self.saw_zero = n == 0;
        Ok(n)
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn chunk_input_eof_step() {
    let cap: usize = kani::any();
    kani::assume(cap > 0 && cap <= 4);
    let left: usize = kani::any();
    let max_read: usize = kani::any();
    kani::assume(max_read > 0);
    let ended: bool = kani::any();
    let count = Cell::new(0);
    let reader = CheckedReader {
        left,
        count: &count,
        saw_zero: ended,
        max_read,
    };
    let mut input = ChunkInput { reader, eof: ended };
    let chunk = input.next_chunk(cap).unwrap();
    let n = if ended { 0 } else { left.min(cap) };
    assert_eq!(count.get(), n);
    assert_eq!(chunk.as_ref().map(Vec::len), (n != 0).then_some(n));
    assert_eq!(input.eof, ended || left < cap);
    assert_eq!(input.eof, input.reader.saw_zero);
    if input.eof {
        // No allocation or call to Read, even with an arbitrary next cap.
        assert!(input.next_chunk(kani::any()).unwrap().is_none());
    }
}

struct CheckedWriter<'a> {
    published: &'a Cell<bool>,
    bytes: usize,
    flushed: bool,
}

impl Write for CheckedWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        assert!(self.published.get(), "salt visible before key publication");
        let n = buf.len().min(7);
        self.bytes += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        assert!(self.published.get());
        assert_eq!(self.bytes, SALT_SIZE);
        self.flushed = true;
        Ok(())
    }
}

#[kani::proof]
#[kani::unwind(36)]
fn encrypt_header_publication_order() {
    let published = Cell::new(false);
    let mut out = CheckedWriter {
        published: &published,
        bytes: 0,
        flushed: false,
    };
    let success: bool = kani::any();
    let r = write_header(
        &mut out,
        || {
            if !success {
                return Err(String::new());
            }
            published.set(true);
            Ok([0; KEY_SIZE])
        },
        |_| Ok(()),
    );
    assert_eq!(r.is_ok(), success);
    assert_eq!(out.flushed, success);
    assert_eq!(out.bytes, if success { SALT_SIZE } else { 0 });
}

#[kani::proof]
#[kani::unwind(36)]
fn decrypt_header_key_open_order() {
    let left: usize = kani::any();
    let max_read: usize = kani::any();
    kani::assume(max_read > 0);
    let count = Cell::new(0);
    let mut input = CheckedReader {
        left,
        count: &count,
        saw_zero: false,
        max_read,
    };
    let opened = Cell::new(false);
    let r = read_header(&mut input, || {
        assert_eq!(
            count.get(),
            left.min(SALT_SIZE),
            "key opened before header read"
        );
        opened.set(true);
        Ok([0; KEY_SIZE])
    });
    assert!(opened.get());
    assert_eq!(r.is_ok(), left >= SALT_SIZE);
}
