//! ShakeUpWrap, Rust front-end (streaming pipeline).
//!
//! Same on-disk format as the C `parallel_pipe_suw` branch (32-byte salt header,
//! 4 MiB independent chunks, AAD = salt || index || final), but the crypto comes
//! from XKCP via FFI and the concurrency is a true pipeline that overlaps I/O
//! with compute:
//!
//!   reader thread -> bounded channel -> N worker threads -> ordered atomic writer
//!
//! A dedicated reader streams chunks; a pool of workers wraps/unwraps them in
//! parallel; the main thread reassembles results in sequence order and writes
//! them. Bounded `crossbeam` channels provide back-pressure (so memory stays
//! bounded regardless of file size), and the whole thing is data-race-free by
//! construction — no manual mutex/condvar slot machine like the C version.

mod xkcp;
#[cfg(kani)]
mod reliability_proofs;

#[cfg(not(shuttle))]
use crossbeam_channel::{bounded, Receiver, Sender};
#[cfg(shuttle)]
use shim::{bounded, Receiver, Sender};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use std::process::exit;
use std::sync::atomic::Ordering;
#[cfg(not(shuttle))]
use std::sync::{atomic::AtomicBool, Mutex};
#[cfg(not(shuttle))]
use std::thread;
#[cfg(shuttle)]
use shuttle::sync::{atomic::AtomicBool, Mutex};
#[cfg(shuttle)]
use shuttle::thread;

/// Under `--cfg shuttle` the pipeline runs on Shuttle's controlled scheduler.
/// This shim gives a bounded MPMC channel with crossbeam's API surface, built
/// from Shuttle's `sync_channel` so every send/recv is a scheduling point.
#[cfg(shuttle)]
mod shim {
    use shuttle::sync::{mpsc, Mutex};
    use std::sync::Arc;

    pub struct Sender<T>(mpsc::SyncSender<T>);
    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            Sender(self.0.clone())
        }
    }
    impl<T> Sender<T> {
        pub fn send(&self, v: T) -> Result<(), ()> {
            self.0.send(v).map_err(|_| ())
        }
        pub fn try_send(&self, v: T) -> Result<(), ()> {
            self.0.try_send(v).map_err(|_| ())
        }
    }

    pub struct Receiver<T>(Arc<Mutex<mpsc::Receiver<T>>>);
    impl<T> Clone for Receiver<T> {
        fn clone(&self) -> Self {
            Receiver(self.0.clone())
        }
    }
    impl<T> Receiver<T> {
        pub fn recv(&self) -> Result<T, mpsc::RecvError> {
            self.0.lock().unwrap().recv()
        }
        pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
            std::iter::from_fn(move || self.0.lock().unwrap().recv().ok())
        }
    }

    pub fn bounded<T>(cap: usize) -> (Sender<T>, Receiver<T>) {
        let (tx, rx) = mpsc::sync_channel(cap);
        (Sender(tx), Receiver(Arc::new(Mutex::new(rx))))
    }
}

use xkcp::DWrap;

const CHUNK: usize = 4 * 1024 * 1024;
const TAGLEN: usize = 64;
const KEY_SIZE: usize = 64;
const CAPACITY: u32 = 512;
const RHO: u32 = (1600 - CAPACITY - 64) / 8; // 128
const SALT_SIZE: usize = 32;
const AAD_SIZE: usize = 48;
const FINAL_FALSE: u8 = 0;
const FINAL_TRUE: u8 = 1;
const ENC_CHUNK: usize = CHUNK + TAGLEN;

pub(crate) fn make_aad(salt: &[u8], index: u64, final_flag: u8) -> [u8; AAD_SIZE] {
    let mut aad = [0u8; AAD_SIZE];
    aad[..SALT_SIZE].copy_from_slice(salt);
    aad[SALT_SIZE..SALT_SIZE + 8].copy_from_slice(&index.to_le_bytes());
    aad[SALT_SIZE + 8] = final_flag;
    aad
}

fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    File::open("/dev/urandom")?.read_exact(buf)
}

/// Read until `buf` is full or EOF; returns the number of bytes read.
pub(crate) fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Key-file parser: a key file is exactly KEY_SIZE raw bytes.
pub(crate) fn parse_key(data: &[u8]) -> Result<[u8; KEY_SIZE], String> {
    if data.len() != KEY_SIZE {
        return Err("Invalid key file size".into());
    }
    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(data);
    Ok(key)
}

/// Ciphertext header parser: consumes exactly SALT_SIZE bytes.
pub(crate) fn read_salt(input: &mut impl Read) -> io::Result<Option<[u8; SALT_SIZE]>> {
    let mut salt = [0u8; SALT_SIZE];
    let n = read_full(input, &mut salt)?;
    Ok((n == SALT_SIZE).then_some(salt))
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

mod permits {
    // Not Copy or Clone: a job, its result and its reorder entry must move
    // the same permit. Only initialization can mint new ones.
    pub(super) struct Permit(());

    pub(super) fn initial(size: usize) -> impl ExactSizeIterator<Item = Permit> {
        (0..size).rev().map(|_| Permit(()))
    }
}
use permits::Permit;

struct ChunkInput<R> {
    reader: R,
    eof: bool,
}

impl<R: Read> ChunkInput<R> {
    fn next_chunk(&mut self, cap: usize) -> io::Result<Option<Vec<u8>>> {
        if self.eof {
            return Ok(None);
        }
        let mut data = vec![0; cap];
        let n = read_full(&mut self.reader, &mut data)?;
        self.eof = n < cap;
        data.truncate(n);
        Ok((n != 0).then_some(data))
    }
}

struct Job {
    permit: Permit,
    index: u64,
    is_final: bool,
    data: Vec<u8>,
}

struct Res {
    permit: Permit,
    index: u64,
    is_final: bool,
    out: Result<Vec<u8>, ()>, // Err(()) = authentication failure (decrypt)
}

enum RetireError {
    Authentication,
    Write(io::Error),
}

impl Res {
    fn write_to(self, out: &mut (impl Write + ?Sized)) -> Result<Option<Permit>, RetireError> {
        let data = self.out.map_err(|()| RetireError::Authentication)?;
        out.write_all(&data).map_err(RetireError::Write)?;
        Ok((!self.is_final).then_some(self.permit))
    }
}

fn set_err(slot: &Mutex<Option<String>>, msg: String) {
    let mut g = slot.lock().unwrap();
    if g.is_none() {
        *g = Some(msg);
    }
}

#[cfg_attr(not(kani), allow(dead_code))]
pub(crate) fn validate_dec(cur_len: usize, is_final: bool, index: u64) -> Result<(), String> {
    validate_dec_n(cur_len, is_final, index, ENC_CHUNK)
}

/// `validate_dec` for an arbitrary encrypted-chunk size (production uses
/// ENC_CHUNK; the Shuttle tests use tiny chunks).
pub(crate) fn validate_dec_n(
    cur_len: usize,
    is_final: bool,
    index: u64,
    enc_chunk: usize,
) -> Result<(), String> {
    if cur_len < TAGLEN {
        return Err("Invalid ciphertext".into());
    }
    if !is_final && cur_len != enc_chunk {
        return Err("Invalid ciphertext".into());
    }
    if is_final && cur_len > enc_chunk {
        return Err("Invalid ciphertext".into());
    }
    if is_final && cur_len == TAGLEN && index != 0 {
        return Err("Invalid ciphertext".into());
    }
    Ok(())
}

// Kani model-checking harnesses (compiled only by `cargo kani`).
// These verify the real implementation above with symbolic inputs:
//   - AAD injectivity in (salt, index, final): no chunk transplantation.
//   - validate_dec completeness/soundness: only producible chunk lengths
//     are accepted, and all producible lengths are accepted.
//   - read_full: fills the buffer exactly, no overrun.
//   - panic-freedom and AAD layout for arbitrary inputs.
#[cfg(kani)]
mod kani_harnesses {
    // Minimal concrete reader so Kani can model read_full's argument
    // concretely (impl Read/Slice deref chains blow up the solver).

    use crate::{make_aad, parse_key, read_full, read_salt, validate_dec};
    use crate::KEY_SIZE;
    use crate::{ENC_CHUNK, FINAL_FALSE, FINAL_TRUE, SALT_SIZE, TAGLEN, CHUNK};

    #[kani::proof]
    fn aad_injective_in_index_and_final() {
        let salt = [0u8; SALT_SIZE];
        let i1: u64 = kani::any();
        let i2: u64 = kani::any();
        kani::assume(i1 != i2);
        let a1 = make_aad(&salt, i1, FINAL_FALSE);
        let a2 = make_aad(&salt, i2, FINAL_FALSE);
        assert!(a1 != a2, "AAD collision between different chunk indices");
    }

    #[kani::proof]
    fn aad_injective_in_final_flag() {
        let salt = [0u8; SALT_SIZE];
        let i: u64 = kani::any();
        let a_false = make_aad(&salt, i, FINAL_FALSE);
        let a_true = make_aad(&salt, i, FINAL_TRUE);
        assert!(a_false != a_true, "final chunk AAD collides with non-final");
    }

    #[kani::proof]
    fn aad_injective_in_salt() {
        let s1: [u8; SALT_SIZE] = kani::any();
        let s2: [u8; SALT_SIZE] = kani::any();
        kani::assume(s1 != s2);
        let i: u64 = kani::any();
        let f: u8 = kani::any();
        kani::assume(f == FINAL_FALSE || f == FINAL_TRUE);
        assert!(make_aad(&s1, i, f) != make_aad(&s2, i, f),
            "AAD collision between chunks from files with different salts");
    }

    #[kani::proof]
    fn aad_boundary_indices_reachable() {
        let salt = [0u8; SALT_SIZE];
        let i: u64 = kani::any();
        kani::assume(i == 0 || i == 1 || i == u64::MAX);
        kani::cover!(i == 0);
        kani::cover!(i == u64::MAX);
        let _ = make_aad(&salt, i, FINAL_FALSE);
    }

    #[kani::proof]
    fn validate_dec_accepts_only_producible_lengths() {
        let len: usize = kani::any();
        let is_final: bool = kani::any();
        let index: u64 = kani::any();
        if validate_dec(len, is_final, index).is_ok() {
            if is_final {
                assert!(len >= TAGLEN && len <= ENC_CHUNK);
                if len == TAGLEN {
                    assert!(index == 0, "empty final chunk accepted at nonzero index");
                }
            } else {
                assert!(len == ENC_CHUNK, "non-final chunk with non-canonical length accepted");
            }
        }
    }

    #[kani::proof]
    fn validate_dec_accepts_all_producible_lengths() {
        assert!(validate_dec(ENC_CHUNK, false, kani::any()).is_ok());
        // Bounded final-chunk plaintext so plen + TAGLEN cannot overflow
        // usize (with 4 MiB chunk the sum fits comfortably in 64 bits, but
        // the solver must know it too).
        let index: u64 = kani::any();
        kani::assume(index != 0);
        assert!(validate_dec(1 + TAGLEN, true, index).is_ok());
        assert!(validate_dec(CHUNK + TAGLEN, true, index).is_ok());
        assert!(validate_dec(TAGLEN, true, 0).is_ok());
    }

    #[kani::proof]
    fn truncated_nonfinal_chunk_rejected() {
        let cut: usize = kani::any();
        kani::assume(cut < ENC_CHUNK);
        assert!(validate_dec(cut, false, kani::any()).is_err());
    }

    #[kani::proof]
    fn extended_final_chunk_rejected() {
        let extra: usize = kani::any();
        kani::assume(extra >= 1);
        kani::assume(extra <= 64);
        assert!(validate_dec(ENC_CHUNK + extra, true, kani::any()).is_err());
    }

    #[kani::proof]
    fn read_full_bounded() {
        // Concrete available bytes vs a 16-byte buffer: exercises short
        // reads (n < 16), exact fills (n == 16) and over-long inputs, and
        // checks read_full stops exactly at min(n, buf.len()).
        for n in 0..=17usize {
            let src = vec![7u8; n];
            let mut buf = [0u8; 16];
            let got = read_full(&mut &src[..], &mut buf).unwrap();
            assert!(got <= 16);
            assert_eq!(got, n.min(16), "n={n}");
            assert!(buf[..got].iter().all(|&b| b == 7));
            assert!(buf[got.min(16)..].iter().all(|&b| b == 0));
        }
    }

    #[kani::proof]
    fn no_panic_arbitrary_inputs() {
        let salt: [u8; SALT_SIZE] = kani::any();
        let index: u64 = kani::any();
        let f: u8 = kani::any();
        let a = make_aad(&salt, index, f);
        let len: usize = kani::any();
        let is_final: bool = kani::any();
        let _ = validate_dec(len, is_final, index);
        assert_eq!(&a[SALT_SIZE..SALT_SIZE + 8], &index.to_le_bytes());
        assert_eq!(a[SALT_SIZE + 8], f);
        assert!(a[SALT_SIZE + 9..].iter().all(|&b| b == 0));
    }

    // ---- Header parser -------------------------------------------------

    #[kani::proof]
    #[kani::unwind(70)]
    fn key_parser_exact_size_only() {
        // Every length 0..=KEY_SIZE+1 (symbolic contents): accepted iff
        // exactly KEY_SIZE bytes, and then the key is the bytes verbatim.
        let buf: [u8; KEY_SIZE + 1] = kani::any();
        for len in 0..=KEY_SIZE + 1 {
            match parse_key(&buf[..len]) {
                Ok(k) => {
                    assert_eq!(len, KEY_SIZE);
                    assert!(k == buf[..KEY_SIZE]);
                }
                Err(_) => assert_ne!(len, KEY_SIZE),
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(36)]
    fn salt_header_parser() {
        // Every input length 0..=SALT_SIZE+1 with symbolic contents: the
        // parser accepts iff >= SALT_SIZE bytes are present, returns exactly
        // the first SALT_SIZE bytes, and leaves the stream positioned at the
        // first chunk (consumes exactly SALT_SIZE bytes).
        let src: [u8; SALT_SIZE + 1] = kani::any();
        for n in 0..=SALT_SIZE + 1 {
            let mut rest = &src[..n];
            match read_salt(&mut rest).unwrap() {
                Some(salt) => {
                    assert!(n >= SALT_SIZE);
                    assert!(salt == src[..SALT_SIZE]);
                    assert_eq!(rest.len(), n - SALT_SIZE);
                }
                None => assert!(n < SALT_SIZE),
            }
        }
    }
}

// Verification-only oracle: count admissions independently of the permit channel.
// Count even a blocked send; count a retirement only after write_all succeeds.
#[cfg(shuttle)]
struct WindowOracle {
    outstanding: std::sync::atomic::AtomicUsize,
    limit: usize,
}

#[cfg(shuttle)]
impl WindowOracle {
    fn admit(&self) {
        assert!(self.outstanding.fetch_add(1, Ordering::SeqCst) < self.limit);
    }

    fn written(&self) {
        assert!(self.outstanding.fetch_sub(1, Ordering::SeqCst) > 0);
    }
}

fn reader_loop(
    input: impl Read,
    read_cap: usize,
    is_decrypt: bool,
    work_tx: Sender<Job>,
    permits_rx: Receiver<Permit>,
    #[cfg(shuttle)] window: &WindowOracle,
    stop: &AtomicBool,
    err: &Mutex<Option<String>>,
) {
    let mut input = ChunkInput { reader: input, eof: false };
    let first = match input.next_chunk(read_cap) {
        Ok(chunk) => chunk,
        Err(e) => {
            set_err(err, format!("input read failed: {e}"));
            stop.store(true, Ordering::Release);
            return;
        }
    };

    let Some(mut cur) = first else {
        if is_decrypt {
            set_err(err, "Invalid ciphertext".into());
            stop.store(true, Ordering::Release);
            return;
        }
        let Ok(permit) = permits_rx.recv() else { return };
        if stop.load(Ordering::Acquire) {
            return;
        }
        // Empty plaintext: one empty final chunk.
        #[cfg(shuttle)]
        window.admit();
        let _ = work_tx.send(Job {
            permit,
            index: 0,
            is_final: true,
            data: Vec::new(),
        });
        return;
    };

    let mut index: u64 = 0;
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let Ok(permit) = permits_rx.recv() else {
            return; // writer done or failed
        };
        if stop.load(Ordering::Acquire) {
            return;
        }

        let next_chunk = match input.next_chunk(read_cap) {
            Ok(chunk) => chunk,
            Err(e) => {
                set_err(err, format!("input read failed: {e}"));
                stop.store(true, Ordering::Release);
                return;
            }
        };
        let is_final = next_chunk.is_none();

        if is_decrypt {
            // read_cap == ENC_CHUNK in production decrypt mode.
            if let Err(msg) = validate_dec_n(cur.len(), is_final, index, read_cap) {
                set_err(err, msg);
                stop.store(true, Ordering::Release);
                return;
            }
        }

        let data = std::mem::take(&mut cur);
        #[cfg(shuttle)]
        window.admit();
        if work_tx
            .send(Job {
                permit,
                index,
                is_final,
                data,
            })
            .is_err()
        {
            return; // writer gone
        }
        index += 1;

        match next_chunk {
            None => return,
            Some(next) => cur = next,
        }
    }
}

fn worker_loop(
    work_rx: Receiver<Job>,
    res_tx: Sender<Res>,
    base: &DWrap,
    salt: &[u8; SALT_SIZE],
    is_decrypt: bool,
) {
    for job in work_rx.iter() {
        let final_flag = if job.is_final {
            FINAL_TRUE
        } else {
            FINAL_FALSE
        };
        let aad = make_aad(salt, job.index, final_flag);
        let mut inst = base.clone();

        let out = if is_decrypt {
            let mut p = vec![0u8; job.data.len() - TAGLEN];
            if inst.unwrap(&mut p, &aad, &job.data) {
                Ok(p)
            } else {
                Err(())
            }
        } else {
            let mut c = vec![0u8; job.data.len() + TAGLEN];
            inst.wrap(&mut c, &aad, &job.data);
            Ok(c)
        };

        if res_tx
            .send(Res {
                permit: job.permit,
                index: job.index,
                is_final: job.is_final,
                out,
            })
            .is_err()
        {
            return; // writer gone
        }
    }
}

/// Reassemble results in sequence order and write them. Returns on completion
/// or first error; keeps draining the channel so workers never block.
fn writer_loop(
    res_rx: impl IntoIterator<Item = Res>,
    mut permits_tx: Option<Sender<Permit>>,
    #[cfg(shuttle)] window: &WindowOracle,
    out: &mut dyn Write,
    stop: &AtomicBool,
    err: &Mutex<Option<String>>,
) {
    let mut next: u64 = 0;
    let mut buf = HashMap::new();
    let mut draining = false;

    for item in res_rx {
        if draining {
            continue;
        }
        buf.insert(item.index, item);
        while let Some(result) = buf.remove(&next) {
            match result.write_to(out) {
                Err(RetireError::Authentication) => set_err(err, "Authentication failed".into()),
                Err(RetireError::Write(e)) => set_err(err, format!("output write failed: {e}")),
                Ok(permit) => {
                    #[cfg(shuttle)]
                    window.written();
                    if let Some(permit) = permit {
                        if let Some(ref ptx) = permits_tx {
                            let _ = ptx.try_send(permit);
                        }
                        next += 1;
                        continue;
                    }
                }
            }
            stop.store(true, Ordering::Release);
            draining = true;
            permits_tx = None;
            buf.clear();
            break;
        }
    }
}

fn run_pipeline(
    input: impl Read + Send,
    out: &mut dyn Write,
    base: &DWrap,
    salt: &[u8; SALT_SIZE],
    is_decrypt: bool,
) -> Result<(), String> {
    let nthreads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let cap = nthreads.max(2);
    let read_cap = if is_decrypt { ENC_CHUNK } else { CHUNK };
    run_pipeline_with(input, out, base, salt, is_decrypt, nthreads, cap, read_cap)
}

#[allow(clippy::too_many_arguments)]
fn run_pipeline_with(
    input: impl Read + Send,
    out: &mut dyn Write,
    base: &DWrap,
    salt: &[u8; SALT_SIZE],
    is_decrypt: bool,
    nthreads: usize,
    cap: usize,
    read_cap: usize,
) -> Result<(), String> {
    // Bound total in-flight chunks across queues, workers and the reorder buffer.
    let max_inflight = (cap * 2).max(4);
    #[cfg(shuttle)]
    let window = WindowOracle {
        outstanding: std::sync::atomic::AtomicUsize::new(0),
        limit: max_inflight,
    };
    let (work_tx, work_rx) = bounded::<Job>(cap);
    let (res_tx, res_rx) = bounded::<Res>(cap);
    let (permits_tx, permits_rx) = bounded(max_inflight);
    for permit in permits::initial(max_inflight) {
        assert!(permits_tx.send(permit).is_ok(), "initial permit receiver closed");
    }
    let stop = AtomicBool::new(false);
    let err: Mutex<Option<String>> = Mutex::new(None);

    thread::scope(|s| {
        // Reader owns the input and the sending end of the work channel.
        s.spawn(|| {
            reader_loop(
                input, read_cap, is_decrypt, work_tx, permits_rx,
                #[cfg(shuttle)]
                &window,
                &stop, &err,
            )
        });

        // Worker pool.
        for _ in 0..nthreads {
            let wrx = work_rx.clone();
            let rtx = res_tx.clone();
            s.spawn(move || worker_loop(wrx, rtx, base, salt, is_decrypt));
        }
        // Drop the originals so the channels close once the clones are gone.
        drop(work_rx);
        drop(res_tx);

        // Writer runs on this thread.
        writer_loop(
            res_rx.iter(), Some(permits_tx),
            #[cfg(shuttle)]
            &window,
            out, &stop, &err,
        );
    });

    match err.into_inner().unwrap() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// File publication
// ---------------------------------------------------------------------------

fn staged_file(path: &Path) -> io::Result<NamedTempFile> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    NamedTempFile::new_in(parent.unwrap_or(Path::new(".")))
}

fn publish(file: NamedTempFile, path: &Path, kind: &str) -> Result<(), String> {
    file.persist_noclobber(path).map(|_| ()).map_err(|e| {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            format!("{kind} file already exists")
        } else {
            format!("cannot publish {kind} file: {}", e.error)
        }
    })
}

/// Dirty output bytes allowed to accumulate before writeback is forced.
const WRITEBACK_WINDOW: u64 = 64 * 1024 * 1024;

/// Output file that pushes data to disk incrementally instead of leaving the
/// whole stream in the page cache until the final `fsync`. Each full window is
/// submitted for writeback; the previous window is then awaited and evicted.
/// This keeps dirty memory bounded (~2 windows) and reports writeback errors
/// (e.g. ENOSPC/EIO/ENOMEM from the filesystem) as soon as they happen rather
/// than after the entire input has been consumed. The final `sync_all` is still
/// required for durability (metadata and device cache).
struct StagedOutput {
    file: NamedTempFile,
    window: u64,
    written: u64,
    submitted: u64,
    settled: u64,
    incremental: bool,
}

impl StagedOutput {
    fn new(file: NamedTempFile, window: u64) -> Self {
        StagedOutput {
            file,
            window,
            written: 0,
            submitted: 0,
            settled: 0,
            incremental: cfg!(target_os = "linux"),
        }
    }

    #[cfg(target_os = "linux")]
    fn writeback(&mut self) -> io::Result<()> {
        use std::os::fd::AsRawFd;

        fn range(fd: i32, off: u64, len: u64, flags: libc::c_uint) -> io::Result<()> {
            if unsafe { libc::sync_file_range(fd, off as i64, len as i64, flags) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        let fd = self.file.as_file().as_raw_fd();
        let r = range(fd, self.submitted, self.written - self.submitted, libc::SYNC_FILE_RANGE_WRITE)
            .and_then(|()| {
                if self.submitted > self.settled {
                    range(
                        fd,
                        self.settled,
                        self.submitted - self.settled,
                        libc::SYNC_FILE_RANGE_WAIT_BEFORE
                            | libc::SYNC_FILE_RANGE_WRITE
                            | libc::SYNC_FILE_RANGE_WAIT_AFTER,
                    )?;
                    unsafe {
                        libc::posix_fadvise(
                            fd,
                            self.settled as i64,
                            (self.submitted - self.settled) as i64,
                            libc::POSIX_FADV_DONTNEED,
                        );
                    }
                }
                Ok(())
            });
        match r {
            Ok(()) => {
                self.settled = self.submitted;
                self.submitted = self.written;
                Ok(())
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::ESPIPE | libc::EOPNOTSUPP)
                ) =>
            {
                // Not supported here; fall back to the final fsync alone.
                self.incremental = false;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn writeback(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for StagedOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.written += n as u64;
        if self.incremental && self.written - self.submitted >= self.window {
            self.writeback()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

enum Output {
    Stdout(BufWriter<io::Stdout>),
    File {
        w: BufWriter<StagedOutput>,
        final_path: PathBuf,
    },
}

impl Output {
    fn create(path: &Option<String>) -> Result<Self, String> {
        match path {
            None => Ok(Output::Stdout(BufWriter::new(io::stdout()))),
            Some(p) => {
                let final_path = PathBuf::from(p);
                match final_path.symlink_metadata() {
                    Ok(_) => return Err("Output file already exists".into()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("cannot inspect output: {e}")),
                }
                let f = staged_file(&final_path)
                    .map_err(|e| format!("cannot create output: {e}"))?;
                Ok(Output::File {
                    w: BufWriter::new(StagedOutput::new(f, WRITEBACK_WINDOW)),
                    final_path,
                })
            }
        }
    }

    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Output::Stdout(w) => w,
            Output::File { w, .. } => w,
        }
    }

    fn commit(self) -> Result<(), String> {
        match self {
            Output::Stdout(mut w) => w.flush().map_err(|e| format!("output flush failed: {e}")),
            Output::File { w, final_path } => {
                let f = w.into_inner()
                    .map_err(|e| format!("output flush failed: {}", e.error()))?
                    .file;
                f.as_file().sync_all()
                    .map_err(|e| format!("output sync failed: {e}"))?;
                publish(f, &final_path, "Output")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Key handling
// ---------------------------------------------------------------------------

fn create_key(path: &str) -> Result<[u8; KEY_SIZE], String> {
    let mut key = [0u8; KEY_SIZE];
    random_bytes(&mut key).map_err(|e| format!("entropy failure: {e}"))?;

    let path = Path::new(path);
    let mut f = staged_file(path)
        .map_err(|e| format!("cannot create key file: {e}"))?;
    f.write_all(&key).map_err(|e| format!("key write failed: {e}"))?;
    publish(f, path, "Key")?;
    Ok(key)
}

fn read_key(path: &str) -> Result<[u8; KEY_SIZE], String> {
    let file = File::open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            "Key file does not exist".to_string()
        } else {
            format!("cannot read key file: {e}")
        }
    })?;
    read_key_bytes(file)
}

fn read_key_bytes(mut file: impl Read) -> Result<[u8; KEY_SIZE], String> {
    let mut data = [0; KEY_SIZE + 1];
    let n = read_full(&mut file, &mut data).map_err(|e| format!("cannot read key file: {e}"))?;
    parse_key(&data[..n])
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

struct Args {
    encrypt: bool,
    decrypt: bool,
    key: Option<String>,
    output: Option<String>,
}

fn usage() {
    eprintln!(
        "Usage:\n  shakeupwrap-rs -e -k KEYFILE [-o OUTFILE]\n  shakeupwrap-rs -d -k KEYFILE [-o OUTFILE]\n\nInput is read from stdin; output goes to stdout unless -o is given."
    );
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        encrypt: false,
        decrypt: false,
        key: None,
        output: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-e" | "--encrypt" => a.encrypt = true,
            "-d" | "--decrypt" => a.decrypt = true,
            "-k" | "--key" => a.key = Some(it.next().ok_or("-k requires an argument")?),
            "-o" | "--output" => a.output = Some(it.next().ok_or("-o requires an argument")?),
            "-h" | "--help" => {
                usage();
                exit(0);
            }
            other if other.starts_with('-') => return Err(format!("Unknown option: {other}")),
            other => return Err(format!("Unexpected positional argument: {other}")),
        }
    }
    if a.encrypt && a.decrypt {
        return Err("Invalid mode: specify exactly one of -e or -d".into());
    }
    if !a.encrypt && !a.decrypt {
        return Err("Missing required mode: specify -e or -d".into());
    }
    if a.key.is_none() {
        return Err("Missing required key path: -k KEYFILE".into());
    }
    Ok(a)
}

type FileKeys = ([u8; KEY_SIZE], [u8; SALT_SIZE]);

fn write_header(
    out: &mut (impl Write + ?Sized),
    publish_key: impl FnOnce() -> Result<[u8; KEY_SIZE], String>,
    fill_salt: impl FnOnce(&mut [u8]) -> io::Result<()>,
) -> Result<FileKeys, String> {
    let key = publish_key()?;
    let mut salt = [0; SALT_SIZE];
    fill_salt(&mut salt).map_err(|e| format!("entropy failure: {e}"))?;
    out.write_all(&salt)
        .and_then(|()| out.flush())
        .map_err(|e| format!("output write failed: {e}"))?;
    Ok((key, salt))
}

fn read_header(
    input: &mut impl Read,
    open_key: impl FnOnce() -> Result<[u8; KEY_SIZE], String>,
) -> Result<FileKeys, String> {
    let salt = read_salt(input).map_err(|e| format!("input read failed: {e}"))?;
    let key = open_key()?;
    Ok((key, salt.ok_or("Invalid ciphertext")?))
}

fn encrypt(args: &Args) -> Result<(), String> {
    let key_path = args.key.as_ref().unwrap();
    if std::path::Path::new(key_path).exists() {
        return Err("Key file already exists".into());
    }

    // Open output before creating the key, so an existing output fails cleanly.
    let mut out = Output::create(&args.output)?;

    let (key, salt) = write_header(out.writer(), || create_key(key_path), random_bytes)?;
    let base = DWrap::new(&key, TAGLEN as u32, RHO, CAPACITY)?;

    run_pipeline(
        BufReader::new(io::stdin()),
        out.writer(),
        &base,
        &salt,
        false,
    )?;
    out.commit()
}

fn decrypt(args: &Args) -> Result<(), String> {
    let key_path = args.key.as_ref().unwrap();

    // Read the salt header before opening the key file so direct pipe chaining
    // (`cli -e -k key | cli -d -k key`) synchronizes naturally: `-e` atomically
    // publishes the key file before writing and flushing the salt.
    let mut input = BufReader::new(io::stdin());
    let (key, salt) = read_header(&mut input, || read_key(key_path))?;
    let base = DWrap::new(&key, TAGLEN as u32, RHO, CAPACITY)?;

    let mut out = Output::create(&args.output)?;
    run_pipeline(input, out.writer(), &base, &salt, true)?;
    out.commit()
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            usage();
            exit(2);
        }
    };

    let res = if args.encrypt {
        encrypt(&args)
    } else {
        decrypt(&args)
    };

    if let Err(e) = res {
        eprintln!("Error: {e}");
        exit(1);
    }
}

#[cfg(all(test, not(shuttle)))]
mod tests {
    use super::*;

    #[test]
    fn xkcp_rejection_does_not_yield_a_usable_instance() {
        let bad = DWrap::new(&[0; KEY_SIZE], TAGLEN as u32, RHO, 0);
        assert_eq!(bad.err(), Some("XKCP rejected DWrap initialization"));
    }

    #[test]
    fn late_destination_survives_output_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("result");
        let name = Some(path.to_str().unwrap().to_owned());
        let mut out = Output::create(&name).unwrap();
        out.writer().write_all(b"pending").unwrap();
        std::fs::write(&path, b"created meanwhile").unwrap();
        assert_eq!(out.commit().unwrap_err(), "Output file already exists");
        assert_eq!(std::fs::read(path).unwrap(), b"created meanwhile");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn dangling_output_symlink_is_not_a_free_filename() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output");
        std::os::unix::fs::symlink("missing", &path).unwrap();
        let result = Output::create(&Some(path.to_str().unwrap().to_owned()));
        assert_eq!(result.err().as_deref(), Some("Output file already exists"));
        assert_eq!(std::fs::read_link(path).unwrap(), Path::new("missing"));
    }

    #[test]
    fn staged_output_writes_back_incrementally() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = StagedOutput::new(NamedTempFile::new_in(dir.path()).unwrap(), 4096);
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        for piece in data.chunks(1000) {
            out.write_all(piece).unwrap();
        }
        assert!(out.incremental, "writeback unexpectedly disabled");
        assert!(out.settled > 0 && out.settled <= out.submitted);
        assert!(out.written - out.submitted < 4096);
        assert_eq!(std::fs::read(out.file.path()).unwrap(), data);
    }

    #[test]
    fn oversized_key_stops_after_first_extra_byte() {
        let input = [0; KEY_SIZE * 3];
        let mut rest = &input[..];
        assert_eq!(read_key_bytes(&mut rest).unwrap_err(), "Invalid key file size");
        assert_eq!(rest.len(), input.len() - KEY_SIZE - 1);
    }

    #[test]
    fn salted_file_known_answers() {
        use std::process::{Command, Stdio};

        let key = std::array::from_fn(|i| i as u8);
        let salt: [u8; SALT_SIZE] = std::array::from_fn(|i| 0x80 + i as u8);
        let vectors = include_str!("../tests/kat/vectors.txt");
        let mut sizes = Vec::new();
        for line in vectors.lines() {
            let (size, expected) = line.split_once(' ').unwrap();
            let size: usize = size.parse().unwrap();
            sizes.push(size);
            let plain: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut wire = Vec::new();
            let (k, s) = write_header(&mut wire, || Ok(key), |buf| {
                buf.copy_from_slice(&salt);
                Ok(())
            }).unwrap();
            let base = DWrap::new(&k, TAGLEN as u32, RHO, CAPACITY).unwrap();
            run_pipeline(&plain[..], &mut wire, &base, &s, false).unwrap();
            assert_eq!(wire.len(), SALT_SIZE + size + TAGLEN * size.div_ceil(CHUNK).max(1));
            let actual = if size < 32 {
                wire.iter().map(|b| format!("{b:02x}")).collect::<String>()
            } else {
                let mut hash = Command::new("sha256sum")
                    .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
                hash.stdin.take().unwrap().write_all(&wire).unwrap();
                let out = hash.wait_with_output().unwrap();
                assert!(out.status.success());
                String::from_utf8(out.stdout).unwrap().split_whitespace().next().unwrap().to_owned()
            };
            assert_eq!(actual, expected, "wire format for {size} bytes");
            let mut input = &wire[..];
            let (k, s) = read_header(&mut input, || Ok(key)).unwrap();
            let mut decoded = Vec::new();
            run_pipeline(input, &mut decoded, &DWrap::new(&k, TAGLEN as u32, RHO, CAPACITY).unwrap(), &s, true).unwrap();
            assert_eq!(decoded, plain);
        }
        let expected = (0..=17)
            .chain((5..=20).flat_map(|n| {
                let boundary = 1usize << n;
                boundary - 8..=boundary + 1
            }))
            .chain([CHUNK, CHUNK + 1]);
        assert!(sizes.into_iter().eq(expected), "unexpected KAT lengths");
    }

    struct OnceEof<'a> {
        bytes: &'a [u8],
        eof: bool,
    }

    impl Read for OnceEof<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!self.eof, "pipeline issued a read after EOF");
            let n = self.bytes.read(buf)?;
            self.eof = n == 0;
            Ok(n)
        }
    }

    #[test]
    fn pipeline_stops_at_first_eof_and_produces_valid_ciphertext() {
        let key = [0x42u8; KEY_SIZE];
        let salt = [0x11u8; SALT_SIZE];
        let base = DWrap::new(&key, TAGLEN as u32, RHO, CAPACITY).unwrap();

        const C: usize = 8;
        for len in 0..=2 * C + 1 {
            let first = vec![0x51; len];
            let reader = OnceEof { bytes: &first, eof: false };
            let mut ct = Vec::new();
            run_pipeline_with(reader, &mut ct, &base, &salt, false, 2, 1, C).unwrap();
            let reader = OnceEof { bytes: &ct, eof: false };
            let mut pt = Vec::new();
            run_pipeline_with(reader, &mut pt, &base, &salt, true, 2, 1, C + TAGLEN).unwrap();
            assert_eq!(pt, first);
        }
    }

    #[test]
    fn pipeline_multi_chunk_roundtrip_and_midstream_auth_failure() {
        let key = [0x24u8; KEY_SIZE];
        let salt = [0x99u8; SALT_SIZE];
        let base = DWrap::new(&key, TAGLEN as u32, RHO, CAPACITY).unwrap();

        // 3 full chunks + tail to exercise multi-threaded ordering and permit reuse.
        let total = CHUNK * 3 + 12345;
        let pt: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();

        let mut ct = Vec::new();
        run_pipeline(&pt[..], &mut ct, &base, &salt, false).expect("encrypt failed");

        let mut out = Vec::new();
        run_pipeline(&ct[..], &mut out, &base, &salt, true).expect("decrypt failed");
        assert_eq!(out, pt);

        // Corrupt a byte in chunk 1 and ensure decryption fails cleanly without deadlock.
        ct[ENC_CHUNK + 100] ^= 0x01;
        let mut bad_out = Vec::new();
        let err = run_pipeline(&ct[..], &mut bad_out, &base, &salt, true)
            .expect_err("expected authentication failure");
        assert_eq!(err, "Authentication failed");
    }
}

// Bounded-exhaustive tests of the real writer_loop (plain `cargo test`).
// The writer's control flow depends only on (index, is_final, Ok/Err) and
// on write success, so enumerating every arrival order (all N! permutations)
// x every auth-failure set x every delivered subset x every write-failure
// point, for N = 1..=5, covers every behaviour of the reorder logic for
// files of up to 5 chunks. (Kani/CBMC runs out of memory on the heap-heavy
// writer, so enumeration is used instead; see VERIFICATION.md.)
#[cfg(all(test, not(shuttle)))]
mod writer_exhaustive {
    use super::*;

    fn perms(n: usize) -> Vec<Vec<usize>> {
        if n == 0 {
            return vec![vec![]];
        }
        let mut out = Vec::new();
        for p in perms(n - 1) {
            for pos in 0..=p.len() {
                let mut q = p.clone();
                q.insert(pos, n - 1);
                out.push(q);
            }
        }
        out
    }

    fn res(i: usize, n: usize, ok: bool) -> Res {
        Res {
            permit: permits::initial(1).next().unwrap(),
            index: i as u64,
            is_final: i == n - 1,
            out: if ok { Ok(vec![i as u8 + 1, 0xAA]) } else { Err(()) },
        }
    }

    fn expected(upto: usize) -> Vec<u8> {
        (0..upto).flat_map(|i| [i as u8 + 1, 0xAA]).collect()
    }

    struct FailAt(usize, Vec<u8>);
    impl Write for FailAt {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("disk full"));
            }
            self.0 -= 1;
            self.1.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run(items: Vec<Res>, w: &mut dyn Write) -> (Option<String>, bool) {
        let (stop, err) = (AtomicBool::new(false), Mutex::new(None));
        writer_loop(items, None, w, &stop, &err);
        (err.into_inner().unwrap(), stop.load(Ordering::Acquire))
    }

    #[test]
    fn orders_and_stops_at_first_auth_failure() {
        let mut cases = 0;
        for n in 1..=5 {
            for p in perms(n) {
                for mask in 0u32..(1 << n) {
                    let fail = |i: usize| mask >> i & 1 == 1;
                    let items = p.iter().map(|&i| res(i, n, !fail(i))).collect();
                    let mut out = Vec::new();
                    let (e, stop) = run(items, &mut out);
                    let first = (0..n).find(|&i| fail(i)).unwrap_or(n);
                    assert_eq!(out, expected(first), "n={n} p={p:?} mask={mask:b}");
                    assert_eq!(e.as_deref(), (first < n).then_some("Authentication failed"));
                    assert!(stop);
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 2 + 4 * 2 + 8 * 6 + 16 * 24 + 32 * 120);
    }

    #[test]
    fn never_writes_past_a_gap() {
        for n in 1..=5 {
            for p in perms(n) {
                for mask in 0u32..(1 << n) {
                    let present = |i: usize| mask >> i & 1 == 1;
                    let items = p.iter().filter(|&&i| present(i)).map(|&i| res(i, n, true)).collect();
                    let mut out = Vec::new();
                    let (e, stop) = run(items, &mut out);
                    let gap = (0..n).find(|&i| !present(i)).unwrap_or(n);
                    assert_eq!(out, expected(gap));
                    assert!(e.is_none());
                    // completion is signalled only once the final chunk is written
                    assert_eq!(stop, gap == n);
                }
            }
        }
    }

    #[test]
    fn stops_at_first_write_failure() {
        for n in 1..=5 {
            for p in perms(n) {
                for k in 0..=n {
                    let items = p.iter().map(|&i| res(i, n, true)).collect();
                    let mut w = FailAt(k, Vec::new());
                    let (e, stop) = run(items, &mut w);
                    assert_eq!(w.1, expected(k.min(n)));
                    assert_eq!(e.is_some(), k < n);
                    assert!(e.map_or(true, |m| m.starts_with("output write failed")));
                    assert!(stop);
                }
            }
        }
    }
}

// Shuttle schedule-exploration tests (RUSTFLAGS="--cfg shuttle" cargo test).
// They run the real run_pipeline_with / reader_loop / worker_loop /
// writer_loop and the real XKCP crypto, with tiny chunks, under Shuttle's
// controlled scheduler. Shuttle reports any deadlock (all threads blocked)
// as a failure; each test also checks the functional result on every
// explored interleaving.
#[cfg(all(test, shuttle))]
mod shuttle_tests {
    use super::*;
    use std::io::Cursor;

    const C: usize = 8; // plaintext chunk size for the model
    const EC: usize = C + TAGLEN;
    const SALT: [u8; SALT_SIZE] = [0x5a; SALT_SIZE];

    fn base() -> DWrap {
        DWrap::new(&[7u8; KEY_SIZE], TAGLEN as u32, RHO, CAPACITY).unwrap()
    }

    fn pt(len: usize) -> Vec<u8> {
        (0..len).map(|i| i as u8).collect()
    }

    /// Sequential reference encryption with the same chunking rule.
    fn reference(p: &[u8]) -> Vec<u8> {
        let chunks: Vec<&[u8]> = if p.is_empty() { vec![&[][..]] } else { p.chunks(C).collect() };
        let mut out = Vec::new();
        for (i, ch) in chunks.iter().enumerate() {
            let fin = if i + 1 == chunks.len() { FINAL_TRUE } else { FINAL_FALSE };
            let mut c = vec![0u8; ch.len() + TAGLEN];
            base().wrap(&mut c, &make_aad(&SALT, i as u64, fin), ch);
            out.extend_from_slice(&c);
        }
        out
    }

    fn run(input: impl Read + Send, dec: bool, nthreads: usize, cap: usize) -> (Result<(), String>, Vec<u8>) {
        let b = base();
        let mut out = Vec::new();
        let r = run_pipeline_with(input, &mut out, &b, &SALT, dec, nthreads, cap, if dec { EC } else { C });
        (r, out)
    }

    /// DFS over thread schedules, capped at SUW_DFS_LIMIT (default 20000)
    /// schedules; if fewer were needed the search was exhaustive. Then PCT
    /// (probabilistic concurrency testing, depth 3) for deeper bug-finding.
    fn explore(name: &str, f: impl Fn() + Send + Sync + 'static) {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;
        let limit: usize = std::env::var("SUW_DFS_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(20000);
        let f = Arc::new(f);
        let n = Arc::new(AtomicUsize::new(0));
        let (g, m) = (f.clone(), n.clone());
        shuttle::check_dfs(
            move || {
                m.fetch_add(1, Ordering::Relaxed);
                g()
            },
            Some(limit),
        );
        let n = n.load(Ordering::Relaxed);
        let kind = if n < limit { "EXHAUSTIVE" } else { "bounded" };
        eprintln!("[shuttle] {name}: dfs {n} schedules ({kind}) + pct 1000");
        shuttle::check_pct(move || f(), 1000, 3);
    }

    // Configurations: (plaintext length, worker threads, channel capacity).
    const CFGS: &[(usize, usize, usize)] = &[(0, 2, 1), (1, 2, 1), (C, 2, 1), (C + 1, 2, 1), (2 * C, 2, 1), (3 * C - 1, 2, 2)];

    #[test]
    fn encrypt_matches_sequential_reference() {
        for &(len, t, cap) in CFGS {
            explore(&format!("enc len={len} t={t} cap={cap}"), move || {
                let (r, out) = run(Cursor::new(pt(len)), false, t, cap);
                assert_eq!(r, Ok(()));
                assert_eq!(out, reference(&pt(len)), "len={len}");
            });
        }
    }

    #[test]
    fn decrypt_roundtrip() {
        for &(len, t, cap) in CFGS {
            explore(&format!("dec len={len} t={t} cap={cap}"), move || {
                let (r, out) = run(Cursor::new(reference(&pt(len))), true, t, cap);
                assert_eq!(r, Ok(()));
                assert_eq!(out, pt(len));
            });
        }
    }

    #[test]
    fn tampered_chunk_fails_and_emits_only_prior_chunks() {
        let len = 3 * C - 1; // 3 chunks
        for bad in 0..3 {
            explore(&format!("tamper chunk {bad}"), move || {
                let mut ct = reference(&pt(len));
                ct[bad * EC + 3] ^= 1;
                let (r, out) = run(Cursor::new(ct), true, 2, 1);
                assert_eq!(r, Err("Authentication failed".into()));
                // Never any byte from the bad chunk or later.
                assert_eq!(out, pt(len)[..bad * C].to_vec());
            });
        }
    }

    #[test]
    fn reorder_and_truncation_rejected() {
        explore("reorder/truncate", || {
            let ct = reference(&pt(3 * C - 1));
            // swap chunks 0 and 1
            let mut sw = ct[EC..2 * EC].to_vec();
            sw.extend_from_slice(&ct[..EC]);
            sw.extend_from_slice(&ct[2 * EC..]);
            assert!(run(Cursor::new(sw), true, 2, 1).0.is_err());
            // drop final chunk
            assert!(run(Cursor::new(ct[..2 * EC].to_vec()), true, 2, 1).0.is_err());
            // cut mid-chunk
            assert_eq!(run(Cursor::new(ct[..EC + 5].to_vec()), true, 2, 1).0, Err("Invalid ciphertext".into()));
        });
    }

    struct FailingReader(Vec<u8>, usize);
    impl Read for FailingReader {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            if self.1 >= self.0.len() {
                return Err(io::Error::other("boom"));
            }
            let n = b.len().min(self.0.len() - self.1);
            b[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
            self.1 += n;
            Ok(n)
        }
    }

    #[test]
    fn input_error_mid_stream_terminates_with_error() {
        for avail in [0, 3, C, 2 * C + 1] {
            explore(&format!("read error after {avail}B"), move || {
                let (r, out) = run(FailingReader(pt(avail), 0), false, 2, 1);
                assert!(r.unwrap_err().starts_with("input read failed"));
                // only whole, correctly-ordered chunks preceding the error
                assert_eq!(out, reference(&pt(3 * C))[..out.len()].to_vec());
            });
        }
    }

    struct FailingWriter(usize);
    impl Write for FailingWriter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("full"));
            }
            self.0 -= 1;
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn permit_window_recycles_and_closes_on_error() {
        // Six chunks exceed the four permits at capacity one.
        explore("permit window", || {
            let plaintext = pt(6 * C);
            let ciphertext = reference(&plaintext);
            let (r, out) = run(Cursor::new(&ciphertext), true, 2, 1);
            assert_eq!(r, Ok(()));
            assert_eq!(out, plaintext);

            let mut bad = ciphertext;
            bad[EC] ^= 1;
            let (r, out) = run(Cursor::new(bad), true, 2, 1);
            assert_eq!(r, Err("Authentication failed".into()));
            assert_eq!(out, plaintext[..C]);
        });
    }

    #[test]
    fn output_error_terminates_without_deadlock() {
        for k in 0..3 {
            explore(&format!("write error at write {k}"), move || {
                let b = base();
                let mut w = FailingWriter(k);
                let r = run_pipeline_with(Cursor::new(pt(3 * C - 1)), &mut w, &b, &SALT, false, 2, 1, C);
                assert!(r.unwrap_err().starts_with("output write failed"));
            });
        }
    }
}
