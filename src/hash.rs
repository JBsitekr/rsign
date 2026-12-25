//! SHA-1 and SHA-256 (one shot, streaming, page by page) and CRC-32.
//!
//! Apple: CommonCrypto uses the CPU's SHA instructions (OpenSSL builds for iOS are often no-asm).
//! Elsewhere: OpenSSL's assembly through its low-level calls. The one-shot SHA1() and SHA256() of
//! OpenSSL 3 look the algorithm up on every call, under a lock that every core then waits for.

use rayon::prelude::*;

/// SHA-1 and SHA-256 of the same bytes.
pub type Sums = ([u8; 20], [u8; 32]);

/// Code is hashed in pages of this size.
pub const PAGE: usize = 4096;

#[cfg(not(target_vendor = "apple"))]
use openssl::sha::{Sha1, Sha256};

#[cfg(target_vendor = "apple")]
use common_crypto::{Sha1, Sha256};

#[cfg(target_vendor = "apple")]
mod common_crypto {
    use std::os::raw::{c_int, c_void};
    extern "C" {
        fn CC_SHA1_Init(c: *mut c_void) -> c_int;
        fn CC_SHA1_Update(c: *mut c_void, d: *const c_void, n: u32) -> c_int;
        fn CC_SHA1_Final(md: *mut u8, c: *mut c_void) -> c_int;
        fn CC_SHA256_Init(c: *mut c_void) -> c_int;
        fn CC_SHA256_Update(c: *mut c_void, d: *const c_void, n: u32) -> c_int;
        fn CC_SHA256_Final(md: *mut u8, c: *mut c_void) -> c_int;
    }
    macro_rules! hasher {
        ($name:ident, $len:literal, $init:ident, $update:ident, $fini:ident) => {
            #[derive(Clone)]
            pub struct $name([u64; 16]); // the C contexts are 96 (SHA-1) and 104 (SHA-256) bytes
            impl $name {
                pub fn new() -> Self {
                    let mut c = [0u64; 16];
                    unsafe { $init(c.as_mut_ptr().cast()) };
                    Self(c)
                }
                pub fn update(&mut self, d: &[u8]) {
                    for part in d.chunks(1 << 30) {
                        unsafe { $update(self.0.as_mut_ptr().cast(), part.as_ptr().cast(), part.len() as u32) };
                    }
                }
                pub fn finish(mut self) -> [u8; $len] {
                    let mut md = [0u8; $len];
                    unsafe { $fini(md.as_mut_ptr(), self.0.as_mut_ptr().cast()) };
                    md
                }
            }
        };
    }
    hasher!(Sha1, 20, CC_SHA1_Init, CC_SHA1_Update, CC_SHA1_Final);
    hasher!(Sha256, 32, CC_SHA256_Init, CC_SHA256_Update, CC_SHA256_Final);
}

pub fn sha1(d: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(d);
    h.finish()
}

pub fn sha256(d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(d);
    h.finish()
}

/// Both hashes of data that arrives in pieces.
#[derive(Clone)]
pub struct Hasher(Sha1, Sha256);

impl Default for Hasher {
    fn default() -> Self {
        Hasher(Sha1::new(), Sha256::new())
    }
}

impl Hasher {
    pub fn update(&mut self, d: &[u8]) {
        let Hasher(a, b) = self;
        if d.len() >= 256 << 10 {
            rayon::join(|| a.update(d), || b.update(d));
        } else {
            a.update(d);
            b.update(d);
        }
    }
    pub fn zeros(&mut self, mut n: usize) {
        while n > 0 {
            let part = n.min(PAGE);
            self.update(&[0; PAGE][..part]);
            n -= part;
        }
    }
    pub fn finish(self) -> Sums {
        (self.0.finish(), self.1.finish())
    }
}

pub fn sums(d: &[u8]) -> Sums {
    let mut h = Hasher::default();
    h.update(d);
    h.finish()
}

/// SHA-256 of every page in the first `len` bytes of `code`, back to back, and the CRC-32 of those
/// bytes, on every core. `head` takes the place of the first bytes, and zeros follow if `code` is
/// shorter than `len`.
pub fn pages(head: &[u8], code: &[u8], len: usize) -> (Vec<u8>, u32) {
    const GROUP: usize = 64; // pages a core takes at a time
    let mut hashes = vec![[0u8; 32]; len.div_ceil(PAGE)];
    // those between `first` and `last` are whole pages of `code`
    let first = head.len().div_ceil(PAGE).min(hashes.len());
    let last = (code.len().min(len) / PAGE).max(first);
    let (before, rest) = hashes.split_at_mut(first);
    let (between, after) = rest.split_at_mut(last - first);
    let mixed = |from: usize, out: &mut [[u8; 32]]| {
        let (start, end) = ((from * PAGE).min(len), ((from + out.len()) * PAGE).min(len));
        let mut b = vec![0u8; end - start];
        for part in [code, head].map(|p| &p[start.min(p.len())..end.min(p.len())]) {
            b[..part.len()].copy_from_slice(part);
        }
        b.chunks(PAGE).zip(out).for_each(|(p, o)| *o = sha256(p));
        (crc32(0, &b), b.len() as u64)
    };
    let whole = |(p, out): (&[[u8; PAGE]], &mut [[u8; 32]])| {
        let mut crc = 0;
        for (p, out) in p.chunks(8).zip(out.chunks_mut(8)) {
            each(p, out);
            crc = crc32(crc, p.as_flattened());
        }
        (crc, p.as_flattened().len() as u64)
    };
    let join = |a: (u32, u64), b: (u32, u64)| (crc32_join(a.0, b.0, b.1), a.1 + b.1);
    let start = mixed(0, before);
    let code = code[(first * PAGE).min(code.len())..][..between.len() * PAGE].as_chunks().0;
    let middle = code.par_chunks(GROUP).zip(between.par_chunks_mut(GROUP)).map(whole).reduce(|| (0, 0), join);
    let crc = join(join(start, middle), mixed(last, after)).0;
    (hashes.into_flattened(), crc)
}

/// SHA-256 of each page.
fn each(pages: &[[u8; PAGE]], out: &mut [[u8; 32]]) {
    #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
    let done = crate::lanes::hash(pages, out);
    #[cfg(not(all(target_arch = "x86_64", not(target_vendor = "apple"))))]
    let done = 0;
    pages.iter().zip(out).skip(done).for_each(|(p, o)| *o = sha256(p));
}

/// CRC-32 of more data after `crc` (0 to start).
pub fn crc32(crc: u32, d: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new_with_initial(crc);
    h.update(d);
    h.finalize()
}

/// CRC-32 of a big piece of data, on every core.
pub fn crc32_all(d: &[u8]) -> u32 {
    d.par_chunks(4 << 20).map(|p| (crc32(0, p), p.len() as u64)).reduce(|| (0, 0), |a, b| (crc32_join(a.0, b.0, b.1), a.1 + b.1)).0
}

/// CRC of A followed by B, from both CRCs and the length of B.
pub fn crc32_join(a: u32, b: u32, len_b: u64) -> u32 {
    let mut h = crc32fast::Hasher::new_with_initial_len(a, 0);
    h.combine(&crc32fast::Hasher::new_with_initial_len(b, len_b));
    h.finalize()
}

/// Known answers: the hash code of a phone can't be tested on a build server, so signing checks it first.
pub fn self_check() -> bool {
    let big = [0u8; 5000];
    let mut h = Hasher::default();
    big.chunks(999).for_each(|c| h.update(c));
    sha1(b"abc")[..4] == [0xa9, 0x99, 0x3e, 0x36]
        && sha256(b"abc")[..4] == [0xba, 0x78, 0x16, 0xbf]
        && sha256(&big)[..4] == [0x7c, 0xa5, 0xbd, 0x87]
        && h.finish() == (sha1(&big), sha256(&big))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        assert!(self_check());
        assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_join(crc32(0, b"hello "), crc32(0, b"world"), 5), crc32(0, b"hello world"));
    }

    #[test]
    fn pages_match_single_hashes() {
        let code: Vec<u8> = (0..PAGE * 130 + 77).map(|i| (i * 7 % 251) as u8).collect();
        let head = vec![9u8; PAGE + 100];
        let mut cases = vec![(&[][..], &code[..], code.len()), (&head[..], &code[..], code.len()), (&head[..50], &code[..], PAGE * 3), (&[][..], &code[..], code.len() + 11), (&head[..], &code[..], PAGE * 140)];
        // every number of pages around a full register, whole or not, with and without a header
        for n in 2..20 {
            for (head, more) in [(&[][..], 0), (&head[..PAGE], 1), (&head[..], 0), (&head[..], PAGE - 1)] {
                cases.extend([(head, &code[..n * PAGE], n * PAGE + more), (head, &code[..n * PAGE + more], n * PAGE)]);
            }
        }
        for (head, code, len) in cases {
            let mut want = code.to_vec();
            want.resize(len, 0);
            want[..head.len()].copy_from_slice(head);
            assert_eq!(pages(head, code, len), (want.chunks(PAGE).flat_map(sha256).collect(), crc32(0, &want)));
        }
        assert_eq!(pages(&[], &[], 0), (vec![], 0));
    }
}
