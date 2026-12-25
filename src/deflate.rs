//! Using most of a deflated file again. Signing changes the first bytes of an executable and those
//! behind its code. The code, nearly all of the file, is still in the old IPA, and deflating it
//! would take longer than everything else.
//!
//! A deflate stream is a row of blocks, which can start at any bit. A block may refer to the 32 KB
//! before it. So the blocks from one after unchanged 32 KB to one in front of the signature can stay.

use crate::{
    files::Bytes,
    hash::{crc32, crc32_join},
};
use std::ops::Range;

/// How far back deflate can refer to.
pub(crate) const WINDOW: usize = 32 << 10;
/// Less than this isn't worth the search.
const LEAST: usize = if cfg!(fuzzing) { 1000 } else { 256 << 10 };

/// The part of a file that is as it was when the file was deflated.
pub(crate) struct Kept<'a> {
    /// Where it is in the file
    pub(crate) at: Range<usize>,
    /// The blocks that unpack to it. They must follow a whole byte, and end with one.
    pub(crate) blocks: [Bytes<'a>; 3],
}

/// `old`: the deflated old file, which had this length and CRC-32. `new`: the file now, with its
/// CRC-32. Up to `end` it should be the same, except for the beginning.
/// None if it is not, or if there is too little to keep.
pub(crate) fn kept<'a>(old: &'a [u8], old_len: usize, old_crc: u32, new: &[u8], new_crc: u32, end: usize) -> Option<Kept<'a>> {
    // something has to come behind it: the end of the new stream
    let end = end.min(old_len).min(new.len().saturating_sub(1));
    if end < LEAST || old.len() >= old_len {
        return None;
    }
    // the first blocks, until the last 32 KB are the same, and the next one starts at an even bit
    let (mut start, mut head, mut work) = (0, Vec::new(), 4 << 20);
    loop {
        if block(old, &mut start, &mut head, &mut work)? {
            return None;
        }
        let from = head.len().checked_sub(WINDOW);
        if start % 2 == 0 && from.is_some_and(|from| new.get(from..head.len()) == Some(&head[from..])) {
            break;
        }
    }

    // The last blocks, from the last one that starts before `end`. Nothing says where blocks start,
    // but few other places look like it, and from none of those do blocks lead to the end of the
    // stream. Bytes seldom get longer when they are deflated, so this is far enough from the end:
    let mut back = (old_len - end) + (old_len - end) / 1000 + (64 << 10);
    let mut tail = vec![0; WINDOW]; // what they refer to is not known yet
    let mut work = old_len.min(32 << 20) * 2;
    let (stop, len) = loop {
        let from = (old.len().saturating_sub(back) * 8).max(start);
        let starts = (from..old.len() * 8).take(4 << 20).filter(|&at| peek(old, at) & 7 == 0b100).find_map(|at| {
            tail.truncate(WINDOW);
            rest(old, at, &mut tail, &mut work)
        });
        if let Some((at, before)) = starts.and_then(|all| all.into_iter().rfind(|(_, before)| tail.len() - before >= old_len - end)) {
            break (at, tail.len() - before);
        }
        if from == start || work == 0 {
            return None;
        }
        back *= 2;
    };
    let at = head.len()..old_len.checked_sub(len)?;
    if at.len() < LEAST {
        return None;
    }
    // again, now that it is known where they are
    tail.clear();
    tail.extend_from_slice(&new[at.end - WINDOW..at.end]);
    rest(old, stop, &mut tail, &mut { usize::MAX })?;

    // Is what lies between really the same? The checksums tell, without a look at it: that of a
    // whole file is made up of those of its parts, each moved by the length of what follows.
    let moved = |crc: u32, by: usize| crc32_join(crc, 0, by as u64);
    let middle = |all: u32, head: &[u8], tail: &[u8]| all ^ moved(crc32(0, head), at.len() + tail.len()) ^ crc32(0, tail);
    let (old_tail, new_tail) = (&tail[WINDOW..], &new[at.end..]);
    if moved(middle(old_crc, &head, old_tail), new_tail.len()) != moved(middle(new_crc, &new[..at.start], new_tail), old_tail.len()) {
        return None;
    }

    // Blocks must stay where they are within a byte: some have bytes in them. So up to three empty
    // blocks of ten bits (010 and seven zeros) go before them, and one that ends with a byte behind.
    let (before, behind) = (start % 8, stop % 8);
    let whole = old.get(start / 8 + 1..stop / 8)?;
    let mut first = [0x02, 0x08, 0x20][..before / 2].to_vec();
    first.push(old[start / 8] & 0xff << before);
    let mut last = vec![old[stop / 8] & !(0xff << behind)];
    last.resize((behind + 3).div_ceil(8), 0); // 000: not the last one, stored
    last.extend([0, 0, 0xff, 0xff]); // its length, twice
    Some(Kept { at, blocks: [Bytes::Own(first), Bytes::Lent(whole), Bytes::Own(last)] })
}

/// The bits from `at` on: 57 or more, with zeros behind the end.
fn peek(data: &[u8], at: usize) -> u64 {
    let mut b = [0; 8];
    match data.get(at / 8..at / 8 + 8) {
        Some(d) => b.copy_from_slice(d),
        None => data.iter().skip(at / 8).zip(&mut b).for_each(|(d, b)| *b = *d),
    }
    u64::from_le_bytes(b) >> (at % 8)
}

fn take(data: &[u8], at: &mut usize, n: usize) -> usize {
    let v = peek(data, *at) & ((1 << n) - 1);
    *at += n;
    v as usize
}

/// Unpacks the blocks from `at` on to the end of `out`. Returns where each starts, and how long
/// `out` was there, if they lead to the end of the stream.
pub(crate) fn rest(data: &[u8], mut at: usize, out: &mut Vec<u8>, work: &mut usize) -> Option<Vec<(usize, usize)>> {
    let mut starts = Vec::new();
    loop {
        starts.push((at, out.len()));
        if block(data, &mut at, out, work)? {
            return (at.div_ceil(8) == data.len()).then_some(starts);
        }
    }
}

/// Unpacks the block at `at` to the end of `out`, and moves `at` behind it. True if it is the last one.
/// `work` is what may still be done, in bytes: whoever made the stream may want to keep us busy.
fn block(data: &[u8], at: &mut usize, out: &mut Vec<u8>, work: &mut usize) -> Option<bool> {
    let mut spend = |n: usize| {
        let left = work.checked_sub(n);
        *work = left.unwrap_or(0);
        left
    };
    const LENGTHS: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const MORE: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    let last = take(data, at, 1) == 1;
    let (texts, distances) = match take(data, at, 2) {
        0 => {
            let from = at.div_ceil(8);
            let word = |i: usize| Some(u16::from_le_bytes(data.get(i..i + 2)?.try_into().unwrap()));
            let len = word(from).filter(|&len| Some(!len) == word(from + 2))? as usize;
            spend(100 + len)?;
            out.extend_from_slice(data.get(from + 4..from + 4 + len)?);
            *at = (from + 4 + len) * 8;
            return Some(last);
        }
        1 => (Code::new(&[[8; 144].as_slice(), &[9; 112], &[7; 24], &[8; 8]].concat())?, Code::new(&[5; 32])?),
        2 => codes(data, at)?,
        _ => return None,
    };
    spend(2000)?; // making the codes takes as long as that many bytes
    while *at <= data.len() * 8 {
        let symbol = texts.next(data, at)?;
        if symbol < 256 {
            spend(1)?;
            out.push(symbol as u8);
            continue;
        }
        if symbol == 256 {
            return Some(last);
        }
        let len = *LENGTHS.get(symbol - 257)? as usize + take(data, at, MORE[symbol - 257] as usize);
        let d = distances.next(data, at)?;
        let back = match d {
            0..4 => d + 1,
            4..30 => ((2 + d % 2) << (d / 2 - 1)) + 1 + take(data, at, d / 2 - 1),
            _ => return None,
        };
        spend(len)?;
        let from = out.len().checked_sub(back)?;
        if back >= len {
            out.extend_from_within(from..from + len);
        } else {
            (from..from + len).for_each(|i| out.push(out[i]));
        }
    }
    None
}

/// The two codes at the start of a block that has its own.
fn codes(data: &[u8], at: &mut usize) -> Option<(Code, Code)> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let (texts, distances, n) = (257 + take(data, at, 5), 1 + take(data, at, 5), 4 + take(data, at, 4));
    if texts > 286 || distances > 30 {
        return None;
    }
    let mut lengths = [0; 19];
    ORDER[..n].iter().for_each(|&i| lengths[i] = take(data, at, 3) as u8);
    let code = Code::new(&lengths)?;
    let mut all = Vec::with_capacity(texts + distances + 138);
    while all.len() < texts + distances {
        let (v, n) = match code.next(data, at)? {
            16 => (*all.last()?, 3 + take(data, at, 2)),
            17 => (0, 3 + take(data, at, 3)),
            18 => (0, 11 + take(data, at, 7)),
            v => (v as u8, 1),
        };
        all.resize(all.len() + n, v);
    }
    if all.len() > texts + distances || all[256] == 0 {
        return None;
    }
    Some((Code::new(&all[..texts])?, Code::new(&all[texts..])?))
}

/// A Huffman code.
struct Code {
    /// For the next bits of the stream: symbol << 4 | bits that it takes, 0 if there is none
    table: Vec<u16>,
}

impl Code {
    /// None if these lengths make no code.
    fn new(lengths: &[u8]) -> Option<Code> {
        let mut count = [0usize; 16];
        lengths.iter().for_each(|&n| count[n as usize] += 1);
        count[0] = 0;
        let longest = count.iter().rposition(|&n| n > 0).unwrap_or(0);
        // the first code of each length
        let (mut next, mut code) = ([0usize; 16], 0);
        for n in 1..=longest {
            code = (code + count[n - 1]) << 1;
            next[n] = code;
        }
        // all of them must be in use, unless it is only one, or none
        let used = code + count[longest];
        if used > 1 << longest || (used < 1 << longest && longest > 1) {
            return None;
        }
        let mut table = vec![0; 1 << longest];
        for (symbol, &n) in lengths.iter().enumerate().filter(|l| *l.1 > 0) {
            let n = n as usize;
            // the stream has the first bit of a code lowest
            let first = next[n].reverse_bits() >> (usize::BITS as usize - n);
            next[n] += 1;
            table[first..].iter_mut().step_by(1 << n).for_each(|t| *t = (symbol << 4 | n) as u16);
        }
        Some(Code { table })
    }

    fn next(&self, data: &[u8], at: &mut usize) -> Option<usize> {
        let t = self.table[peek(data, *at) as usize & (self.table.len() - 1)] as usize;
        *at += t & 15;
        (t > 0).then_some(t >> 4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

    /// Bytes with repeats near and far, like code. So many percent of it are noise, like hashes.
    fn bytes(len: usize, seed: u64, noise: usize) -> Vec<u8> {
        let mut x = seed << 1 | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut b: Vec<u8> = Vec::with_capacity(len + 100);
        while b.len() < len {
            let r = next();
            let noisy = (b.len() / 50_000 * 37 + seed as usize) % 100 < noise;
            if noisy || r % 3 == 0 || b.len() < 9 {
                b.extend(if noisy { r } else { r & 0x0f0f_3f3f_07ff_0f1f }.to_le_bytes());
            } else {
                let back = 1 + (r >> 8) as usize % b.len().min(if r & 4 == 0 { WINDOW } else { 200 });
                (0..3 + (r >> 40) as usize % 16).for_each(|_| b.push(b[b.len() - back]));
            }
        }
        b.truncate(len);
        b
    }

    /// 0 to 9: zlib's levels; 10 and 20: 1 and 2 in pieces, like those made here; 101 to 112: libdeflate's levels.
    fn deflate(how: u32, d: &[u8]) -> Vec<u8> {
        if how > 100 {
            let mut c = libdeflater::Compressor::new(libdeflater::CompressionLvl::new(how as i32 - 100).unwrap());
            let mut out = vec![0; c.deflate_compress_bound(d.len())];
            let n = c.deflate_compress(d, &mut out).unwrap();
            out.truncate(n);
            return out;
        }
        let mut c = Compress::new(Compression::new(if how > 9 { how / 10 } else { how }), false);
        let mut out = Vec::with_capacity(d.len() / 8 * 9 + 1000);
        if how > 9 {
            for piece in d.chunks(200_001) {
                c.compress_vec(piece, &mut out, FlushCompress::Sync).unwrap();
            }
        }
        assert_eq!(c.compress_vec(&d[c.total_in() as usize..], &mut out, FlushCompress::Finish).unwrap(), Status::StreamEnd);
        out
    }

    fn inflate(d: &[u8], most: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(most + 1);
        let mut i = Decompress::new(false);
        let done = i.decompress_vec(d, &mut out, FlushDecompress::Finish);
        (matches!(done, Ok(Status::StreamEnd)) && i.total_in() as usize == d.len()).then_some(out)
    }

    #[test]
    fn blocks_are_what_they_were() {
        for len in [0, 1, 300, 70_000, 700_000] {
            for noise in [0, 30, 100] {
                let data = bytes(len, len as u64, noise);
                for how in [0, 1, 2, 6, 9, 20, 101, 106, 112] {
                    let packed = deflate(how, &data);
                    let mut out = Vec::new();
                    let mut read = |d: &[u8], mut work| {
                        out.clear();
                        rest(d, 0, &mut out, &mut work).is_some() && out == data
                    };
                    assert!(read(&packed, usize::MAX) && read(&packed, 100_000 + 2 * len), "{len} {noise} {how}");
                    assert!(len == 0 || !read(&packed, len - 1));
                    assert!(!read(&packed[..packed.len() - 1], usize::MAX) && !read(&[&packed[..], &[0]].concat(), usize::MAX));
                }
            }
        }
    }

    /// What zlib refuses is refused, and the rest is read as zlib reads it.
    #[test]
    fn damaged_blocks() {
        let data = bytes(5000, 5, 10);
        let mut read = 0;
        for how in [0, 1, 2, 6, 106] {
            let packed = deflate(how, &data);
            for i in 0..3000 {
                let mut d = packed.clone();
                // most of the time where the codes are
                let bit = i * 7919 % if i % 4 == 0 { d.len() * 8 } else { 800 };
                d[bit / 8] ^= 1 << (bit % 8);
                let mut out = Vec::new();
                let ours = rest(&d, 0, &mut out, &mut { usize::MAX }).map(|_| out);
                assert!(ours == inflate(&d, 2_000_000), "{how} {bit}");
                read += ours.is_some() as usize;
            }
        }
        assert!((1000..14_500).contains(&read), "{read}");
    }

    /// Codes that damage seldom leads to: without an end, too many, and a repeat that goes too far.
    #[test]
    fn odd_codes() {
        // the last block, with only these lengths of codes: 1 (as bit 0), and runs of zeros (as bit 1)
        let read = |texts: u64, distances: u64, lengths: &[usize]| {
            let mut bits = vec![(1, 1), (2, 2), (texts - 257, 5), (distances - 1, 5), (14, 4)];
            bits.extend((0..18).map(|i| ((i == 2 || i == 17) as u64, 3)));
            bits.extend(lengths.iter().map(|&zeros| if zeros == 0 { (0, 1) } else { (1 | (zeros as u64 - 11) << 1, 8) }));
            bits.push((1, 1)); // the second code
            let all: Vec<u64> = bits.iter().flat_map(|&(v, n)| (0..n).map(move |i| v >> i & 1)).collect();
            let d: Vec<u8> = all.chunks(8).map(|b| b.iter().enumerate().map(|(i, b)| (b << i) as u8).sum()).collect();
            let ours = rest(&d, 0, &mut Vec::new(), &mut 100_000).is_some();
            assert_eq!(ours, inflate(&d, 1000).is_some());
            ours
        };
        assert!(read(257, 1, &[138, 117, 0, 0, 0]) && read(286, 30, &[138, 117, 0, 0, 57, 0, 0]));
        assert!(!read(267, 1, &[138, 116, 0, 0, 11, 0]));
        assert!(!read(286, 31, &[138, 117, 0, 0, 58, 0, 0]) && !read(287, 30, &[138, 117, 0, 0, 58, 0, 0]));
        assert!(!read(257, 12, &[138, 117, 0, 0, 13]));
    }

    /// All codes are in use, or there is only one, or none.
    #[test]
    fn whole_codes() {
        let good = |lengths: &[u8]| Code::new(lengths).is_some();
        assert!(good(&[]) && good(&[0, 0]) && good(&[0, 1]) && good(&[1, 1]) && good(&[2, 1, 0, 2]) && good(&[15; 1 << 15]));
        assert!(!good(&[2]) && !good(&[2, 1]) && !good(&[1, 1, 1]) && !good(&[2, 2, 1, 2]) && !good(&[15; 300]));
    }

    #[test]
    fn keeps_the_middle() {
        let (mut starts, mut ends) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
        for i in 0..36 {
            let (len, old_tail, new_tail) = (1_000_000 + i * 11_003, [0, 5_000, 90_000, 300_000][i % 4], [0, 70_000, 300_000][i % 3]);
            let code = bytes(len, i as u64, [0, 15, 30][i % 3]);
            let old = [&code[..], &bytes(old_tail, 100, [0, 100][i % 2])].concat();
            let mut new = [&code[..], &bytes(new_tail, 200, 100)].concat();
            (0..20_000).step_by(1 + i * 300).for_each(|at| new[at] ^= 0x55);
            let packed = deflate([2, 3, 5, 6, 9, 20, 20, 101, 106][i % 9], &old);
            let keep = |new: &[u8], old_len, old_crc| kept(&packed, old_len, old_crc, new, crc32(0, new), len);

            let k = keep(&new, old.len(), crc32(0, &old)).unwrap_or_else(|| panic!("{i}"));
            assert!(k.at.start >= WINDOW && k.at.end <= len && k.at.len() > len / 3, "{i}: {:?} of {len}", k.at);
            // with stored blocks around it
            let stored = |d: &[u8], last: u8| {
                let head = |c: &[u8]| [&[0][..], &(c.len() as u16).to_le_bytes(), &(!(c.len() as u16)).to_le_bytes()].concat();
                let mut all: Vec<_> = d.chunks(65535).map(|c| [&head(c), c].concat()).collect();
                all.last_mut().unwrap()[0] = last;
                all.concat()
            };
            let all = [&stored(&new[..k.at.start], 0)[..], &k.blocks[0], &k.blocks[1], &k.blocks[2], &stored(&new[k.at.end..], 1)].concat();
            assert!(inflate(&all, new.len()).unwrap() == new, "{i}");
            starts.insert(k.blocks[0].len());
            ends.insert(k.blocks[2].len());

            if i % 4 > 0 {
                continue;
            }
            // a byte in the middle, and wrong promises
            let mut other = new.clone();
            other[(k.at.start + k.at.end) / 2] ^= 1;
            assert!(keep(&other, old.len(), crc32(0, &old)).is_none());
            assert!(keep(&new, old.len(), crc32(0, &old) ^ 1).is_none());
            assert!(keep(&new, old.len() + 1, crc32(0, &old)).is_none());
            assert!(kept(&packed[..packed.len() - 1], old.len(), crc32(0, &old), &new, crc32(0, &new), len).is_none());
        }
        assert_eq!((starts.len(), ends.len()), (4, 2)); // any even bit, and ends that fit into a byte or don't
    }

    #[test]
    fn nothing_to_keep() {
        let data = bytes(900_000, 3, 0);
        let packed = deflate(6, &data);
        let crc = crc32(0, &data);
        let with = |new: &[u8], end| kept(&packed, data.len(), crc, new, crc32(0, new), end).is_some();
        assert!(with(&data, data.len()) && with(&data, usize::MAX));
        assert!(!with(&data, 1000) && !with(&data[..100_000], 100_000) && !with(&[], data.len()) && !with(&bytes(900_000, 4, 0), data.len()));
        assert!(kept(&[], 900_000, crc, &data, crc, 900_000).is_none());
        // no block with its own codes
        assert!([0, 1, 10].iter().all(|&how| kept(&deflate(how, &data), data.len(), crc, &data, crc, data.len()).is_none()));
        // so many empty blocks that the stream is longer than the file
        let mut packed = deflate(20, &data);
        assert!(kept(&packed, data.len(), crc, &data, crc, data.len()).is_some());
        let at = packed.windows(4).position(|w| w == [0, 0, 0xff, 0xff]).unwrap() + 4;
        packed.splice(at..at, [0, 0, 0, 0xff, 0xff].repeat(data.len() / 5));
        assert!(inflate(&packed, data.len()).unwrap() == data && kept(&packed, data.len(), crc, &data, crc, data.len()).is_none());
    }
}
