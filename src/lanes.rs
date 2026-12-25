//! SHA-256 of several pages at once, for PC processors without instructions for SHA (Intel's before
//! 2021, mostly). A register holds the same word of 4 or 8 pages, and every step is done for all of
//! them.

use crate::hash::PAGE;
use std::{arch::x86_64::*, array, mem::transmute_copy};

type Page = [u8; PAGE];

const START: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Hashes pages from the first on, as many as fill registers. Returns how many.
pub(crate) fn hash(pages: &[Page], out: &mut [[u8; 32]]) -> usize {
    if is_x86_feature_detected!("sha") {
        0 // with these OpenSSL is faster
    } else if is_x86_feature_detected!("avx2") {
        groups(pages, out, eight)
    } else {
        groups(pages, out, four)
    }
}

fn groups<const N: usize>(pages: &[Page], out: &mut [[u8; 32]], hash: unsafe fn([&Page; N]) -> [[u8; 32]; N]) -> usize {
    for (p, o) in pages.as_chunks().0.iter().zip(out.as_chunks_mut().0) {
        *o = unsafe { hash(p.each_ref()) };
    }
    pages.len() / N * N
}

unsafe fn four(pages: [&Page; 4]) -> [[u8; 32]; 4] {
    unsafe { many::<__m128i, 4>(pages) }
}

#[target_feature(enable = "avx2")]
unsafe fn eight(pages: [&Page; 8]) -> [[u8; 32]; 8] {
    unsafe { many::<__m256i, 8>(pages) }
}

trait Register: Copy {
    unsafe fn all(v: u32) -> Self;
    unsafe fn add(self, o: Self) -> Self;
    unsafe fn xor(self, o: Self) -> Self;
    unsafe fn and(self, o: Self) -> Self;
    unsafe fn right<const N: i32>(self) -> Self;
    unsafe fn left<const N: i32>(self) -> Self;
}

macro_rules! register {
    ($v:ty: $all:ident $add:ident $xor:ident $and:ident $right:ident $left:ident) => {
        impl Register for $v {
            #[inline(always)]
            unsafe fn all(v: u32) -> Self { unsafe { $all(v as i32) } }
            #[inline(always)]
            unsafe fn add(self, o: Self) -> Self { unsafe { $add(self, o) } }
            #[inline(always)]
            unsafe fn xor(self, o: Self) -> Self { unsafe { $xor(self, o) } }
            #[inline(always)]
            unsafe fn and(self, o: Self) -> Self { unsafe { $and(self, o) } }
            #[inline(always)]
            unsafe fn right<const N: i32>(self) -> Self { unsafe { $right::<N>(self) } }
            #[inline(always)]
            unsafe fn left<const N: i32>(self) -> Self { unsafe { $left::<N>(self) } }
        }
    };
}
register!(__m128i: _mm_set1_epi32 _mm_add_epi32 _mm_xor_si128 _mm_and_si128 _mm_srli_epi32 _mm_slli_epi32);
register!(__m256i: _mm256_set1_epi32 _mm256_add_epi32 _mm256_xor_si256 _mm256_and_si256 _mm256_srli_epi32 _mm256_slli_epi32);

/// `V` holds `N` words. The names are those of the standard (FIPS 180-4), but for `z`, which is its h.
#[inline(always)]
unsafe fn many<V: Register, const N: usize>(pages: [&Page; N]) -> [[u8; 32]; N] {
    unsafe {
        let mut h = START.map(|v| V::all(v));
        for block in 0..=PAGE / 64 {
            let mut w = [V::all(0); 16];
            for (t, w) in w.iter_mut().enumerate() {
                *w = if block < PAGE / 64 {
                    transmute_copy::<[u32; N], V>(&pages.map(|p| u32::from_be_bytes(p.as_chunks().0[16 * block + t])))
                } else {
                    // the end of the message: a one, zeros, and its length in bits
                    V::all(match t { 0 => 1 << 31, 15 => PAGE as u32 * 8, _ => 0 })
                };
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut z] = h;
            macro_rules! round {
                ($a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $z:ident $t:expr) => {{
                    let t = $t;
                    if t >= 16 {
                        let (x, y) = (w[(t + 1) & 15], w[(t + 14) & 15]);
                        let s0 = x.right::<3>().xor(x.right::<7>()).xor(x.left::<25>()).xor(x.right::<18>()).xor(x.left::<14>());
                        let s1 = y.right::<10>().xor(y.right::<17>()).xor(y.left::<15>()).xor(y.right::<19>()).xor(y.left::<13>());
                        w[t & 15] = w[t & 15].add(w[(t + 9) & 15]).add(s0).add(s1);
                    }
                    let s1 = $e.right::<6>().xor($e.left::<26>()).xor($e.right::<11>()).xor($e.left::<21>()).xor($e.right::<25>()).xor($e.left::<7>());
                    let t1 = $z.add(V::all(K[t])).add(w[t & 15]).add(s1).add($g.xor($e.and($f.xor($g))));
                    let s0 = $a.right::<2>().xor($a.left::<30>()).xor($a.right::<13>()).xor($a.left::<19>()).xor($a.right::<22>()).xor($a.left::<10>());
                    $d = $d.add(t1);
                    $z = t1.add(s0).add($a.and($b).xor($c.and($a.xor($b))));
                }};
            }
            for t in (0..64).step_by(8) {
                round!(a b c d e f g z t);
                round!(z a b c d e f g t + 1);
                round!(g z a b c d e f t + 2);
                round!(f g z a b c d e t + 3);
                round!(e f g z a b c d t + 4);
                round!(d e f g z a b c t + 5);
                round!(c d e f g z a b t + 6);
                round!(b c d e f g z a t + 7);
            }
            for (h, v) in h.iter_mut().zip([a, b, c, d, e, f, g, z]) {
                *h = h.add(v);
            }
        }
        let words = h.map(|v| transmute_copy::<V, [u32; N]>(&v));
        array::from_fn(|page| {
            let mut out = [0; 32];
            for (o, w) in out.as_chunks_mut().0.iter_mut().zip(&words) {
                *o = w[page].to_be_bytes();
            }
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;

    /// Both widths, whichever this processor would use.
    #[test]
    fn same_as_one_by_one() {
        let data: Vec<u8> = (0..18 * PAGE as u64).map(|i| (i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8).collect();
        let pages = data.as_chunks().0;
        let want: Vec<_> = pages.iter().map(|p| sha256(p)).collect();
        let mut out = vec![[0; 32]; pages.len()];
        assert_eq!(groups(pages, &mut out, four), 16);
        assert!(out[..16] == want[..16] && out[16..] == [[0; 32]; 2]);
        if is_x86_feature_detected!("avx2") {
            out.fill([0; 32]);
            assert_eq!(groups(pages, &mut out, eight), 16);
            assert!(out[..16] == want[..16]);
        }
    }
}
