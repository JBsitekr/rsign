//! Blocks of a deflated file that are used again. With new ones around them they must unpack to the
//! new file, and a damaged stream must be read as zlib reads it.
#![no_main]

#[path = "../../src/deflate.rs"]
mod deflate;

use arbitrary::Arbitrary;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use libfuzzer_sys::fuzz_target;
use rsign::{files, hash};

#[derive(Arbitrary, Debug)]
struct Input {
    /// What the file is made of: kind, length, and distance or seed
    code: Vec<(u8, u16, u16)>,
    level: u8,
    /// Input after which the compressor ends a block
    flush: Vec<u16>,
    old_tail: Vec<(u8, u16, u16)>,
    new_tail: Vec<(u8, u16, u16)>,
    changes: Vec<(u32, u8)>,
    damage: Vec<(u16, u8)>,
}

fn bytes(parts: &[(u8, u16, u16)], most: usize) -> Vec<u8> {
    let mut b: Vec<u8> = Vec::new();
    for &(kind, len, from) in parts {
        let (len, back) = ((len as usize).min(most - b.len()), from as usize % 32768 + 1);
        let mut x = from as u64 + 1;
        for i in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b.push(match kind % 4 {
                0 => x as u8,
                1 => b"load store add branch"[x as usize % 21],
                2 if back <= b.len() => b[b.len() - back],
                _ => (i / 7) as u8,
            });
        }
    }
    b
}

fn pack(file: &[u8], part: std::ops::Range<usize>, level: u8, ends: impl Iterator<Item = usize>, last: bool) -> Vec<u8> {
    let mut c = Compress::new(Compression::new(level as u32 % 10), false);
    if part.start > 0 && level % 10 > 0 {
        c.set_dictionary(&file[part.start.saturating_sub(deflate::WINDOW)..part.start]).unwrap();
    }
    let mut out = Vec::with_capacity(part.len() / 8 * 9 + 100_000);
    let mut at = part.start;
    for end in ends.chain([part.end]) {
        let end = end.clamp(at, part.end);
        let how = if last && end == part.end { FlushCompress::Finish } else { FlushCompress::Sync };
        c.compress_vec(&file[at..end], &mut out, how).unwrap();
        at = end;
    }
    assert!(out.len() < out.capacity());
    out
}

fn unpack(d: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(most);
    let mut i = Decompress::new(false);
    let done = i.decompress_vec(d, &mut out, FlushDecompress::Finish);
    (matches!(done, Ok(Status::StreamEnd)) && i.total_in() as usize == d.len()).then_some(out)
}

fuzz_target!(|input: Input| {
    let code = bytes(&input.code, 150_000);
    let old = [&code[..], &bytes(&input.old_tail, 20_000)].concat();
    let mut new = [&code[..], &bytes(&input.new_tail, 20_000)].concat();
    for &(at, with) in &input.changes {
        // mostly in the beginning
        let at = if at >> 31 == 0 { at as usize % 5000 } else { at as usize % 180_000 };
        new.get_mut(at).into_iter().for_each(|b| *b ^= with);
    }
    let mut end = 0;
    let ends: Vec<_> = input.flush.iter().map(|&n| (end += n as usize + 1, end).1).take_while(|&n| n < old.len()).collect();
    let mut packed = pack(&old, 0..old.len(), input.level, ends.into_iter(), true);
    let (old_crc, new_crc) = (hash::crc32(0, &old), hash::crc32(0, &new));

    if let Some(k) = deflate::kept(&packed, old.len(), old_crc, &new, new_crc, code.len()) {
        assert!(new[k.at.clone()] == old[k.at.clone()] && k.at.end <= code.len());
        let none = || std::iter::empty();
        let all = [&pack(&new, 0..k.at.start, 6, none(), false)[..], &k.blocks[0], &k.blocks[1], &k.blocks[2], &pack(&new, k.at.end..new.len(), 6, none(), true)].concat();
        assert!(unpack(&all, new.len() + 1).unwrap() == new);
    }

    for &(at, with) in &input.damage {
        let at = at as usize % packed.len();
        packed[at] ^= with;
    }
    const MOST: usize = 1_000_000;
    let mut ours = Vec::new();
    let good = deflate::rest(&packed, 0, &mut ours, &mut { MOST * 100 }).is_some();
    let theirs = unpack(&packed, MOST);
    if ours.len() < MOST {
        assert_eq!(good, theirs.is_some());
        assert!(!good || theirs.unwrap() == ours);
    }
    let _ = deflate::kept(&packed, old.len(), old_crc, &new, new_crc, code.len());
});
