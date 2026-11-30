//! Safe wrapper over the XKCP ShakingUpAE DWrap primitive via the C shim.
//!
//! The DWrap instance is plain old data (a Keccak sponge state plus a few
//! integers, no pointers), so the opaque byte buffer can be cloned with a
//! simple copy — exactly what `SHAKE_Wrap_Clone` does. That is the whole trick
//! that makes the parallel version safe: every worker clones the keyed base
//! instance and mutates only its own copy.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::os::raw::{c_int, c_uint, c_void};
use std::ptr::NonNull;

extern "C" {
    fn suw_dwrap_size() -> usize;
    fn suw_dwrap_align() -> usize;
    fn suw_dwrap_init(
        d: *mut c_void,
        k: *const u8,
        klen: c_uint,
        taglen: c_uint,
        rho: c_uint,
        c: c_uint,
    ) -> c_int;
    fn suw_dwrap_clone(dst: *mut c_void, src: *const c_void);
    fn suw_dwrap_wrap(
        d: *mut c_void,
        c_out: *mut u8,
        a: *const u8,
        alen: usize,
        p: *const u8,
        plen: usize,
    );
    fn suw_dwrap_unwrap(
        d: *mut c_void,
        p: *mut u8,
        a: *const u8,
        alen: usize,
        c_in: *const u8,
        clen: usize,
    ) -> c_int;
}

/// A keyed DWrap instance allocated with the exact alignment required by XKCP.
pub struct DWrap {
    ptr: NonNull<u8>,
    layout: Layout,
    taglen: usize,
}

// The buffer holds only plain-old-data sponge state and owns no foreign handles.
unsafe impl Send for DWrap {}
unsafe impl Sync for DWrap {}

impl DWrap {
    fn alloc_buf(layout: Layout) -> NonNull<u8> {
        let raw = unsafe { alloc_zeroed(layout) };
        NonNull::new(raw).unwrap_or_else(|| handle_alloc_error(layout))
    }

    pub fn new(key: &[u8], taglen: u32, rho: u32, capacity: u32) -> Result<Self, &'static str> {
        let klen = c_uint::try_from(key.len()).map_err(|_| "key length exceeds XKCP limit")?;
        let size = unsafe { suw_dwrap_size() };
        let align = unsafe { suw_dwrap_align() };
        let layout = Layout::from_size_align(size, align).expect("invalid DWrap layout");
        let instance = DWrap {
            ptr: Self::alloc_buf(layout),
            layout,
            taglen: taglen as usize,
        };
        let status = unsafe {
            suw_dwrap_init(
                instance.ptr.as_ptr() as *mut c_void,
                key.as_ptr(),
                klen,
                taglen,
                rho,
                capacity,
            )
        };
        if status != 0 {
            return Err("XKCP rejected DWrap initialization");
        }
        Ok(instance)
    }

    /// Encrypt `plaintext` into `out` (which must be `plaintext.len() + taglen`).
    pub fn wrap(&mut self, out: &mut [u8], aad: &[u8], plaintext: &[u8]) {
        assert_eq!(
            out.len(),
            plaintext.len() + self.taglen,
            "wrap output buffer length mismatch"
        );
        unsafe {
            suw_dwrap_wrap(
                self.ptr.as_ptr() as *mut c_void,
                out.as_mut_ptr(),
                aad.as_ptr(),
                aad.len(),
                plaintext.as_ptr(),
                plaintext.len(),
            );
        }
    }

    /// Decrypt+verify `ciphertext` into `out`. Returns true iff the tag is valid.
    pub fn unwrap(&mut self, out: &mut [u8], aad: &[u8], ciphertext: &[u8]) -> bool {
        assert!(
            ciphertext.len() >= self.taglen && out.len() == ciphertext.len() - self.taglen,
            "unwrap buffer length mismatch"
        );
        let r = unsafe {
            suw_dwrap_unwrap(
                self.ptr.as_ptr() as *mut c_void,
                out.as_mut_ptr(),
                aad.as_ptr(),
                aad.len(),
                ciphertext.as_ptr(),
                ciphertext.len(),
            )
        };
        r == 0
    }
}

impl Clone for DWrap {
    fn clone(&self) -> Self {
        let ptr = Self::alloc_buf(self.layout);
        unsafe {
            suw_dwrap_clone(
                ptr.as_ptr() as *mut c_void,
                self.ptr.as_ptr() as *const c_void,
            );
        }
        DWrap {
            ptr,
            layout: self.layout,
            taglen: self.taglen,
        }
    }
}

impl Drop for DWrap {
    fn drop(&mut self) {
        unsafe {
            for i in 0..self.layout.size() {
                std::ptr::write_volatile(self.ptr.as_ptr().add(i), 0);
            }
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}
