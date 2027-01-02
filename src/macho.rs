//! Mach-O files, thin or fat: reading untrusted headers, and signing.
//! Port of zsign archo.cpp / macho.cpp. Little-endian slices only (every iOS binary).

use crate::{
    files::{self, Known, Whole},
    hash::{self, Hasher, Sums},
    plists,
    sign::{Asset, Res, Seal, Slip},
};
use memmap2::{Mmap, MmapOptions};
use std::{
    fmt::Display,
    fs::{self, File, OpenOptions},
    io,
    ops::Range,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MH_MAGIC: u32 = 0xfeedface;
const MH_MAGIC_64: u32 = 0xfeedfacf;
const FAT_MAGIC: u32 = 0xbebafeca; // read little-endian, though a fat header is big-endian
/// Java classes have the same magic. Where the number of slices would be is their version: 45 and up.
const MAX_SLICES: u32 = 32;
const MH_OBJECT: u32 = 0x1;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub(crate) const LC_LOAD_DYLIB: u32 = 0xc;
pub(crate) const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
pub(crate) const LC_CODE_SIGNATURE: u32 = 0x1d;
const MH_EXECUTE: u32 = 0x2;
const MH_DYLIB: u32 = 0x6;

pub(crate) fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
pub(crate) fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn name16(b: &[u8], o: usize) -> &[u8] {
    let s = &b[o..o + 16];
    &s[..s.iter().position(|&c| c == 0).unwrap_or(16)]
}
/// zsign ByteAlign: adds a whole `a` even when already aligned
fn byte_align(v: u32, a: u32) -> Option<u32> {
    v.checked_add(a - v % a)
}

/// Does a file start like a Mach-O file that can be loaded, and so has to be signed? Object files
/// (.o) and static libraries (.a) can't. `b`: the file, or its first bytes, 20 at least.
pub fn is_macho(b: &[u8]) -> bool {
    let thin = |b: &[u8]| {
        b.len() >= 16
            && match rd32(b, 0) {
                MH_MAGIC | MH_MAGIC_64 => rd32(b, 12) != MH_OBJECT,
                0xcefaedfe | 0xcffaedfe => true, // big-endian
                _ => false,
            }
    };
    if b.len() < 20 || rd32(b, 0) != FAT_MAGIC {
        return thin(b);
    }
    rd32(b, 4).swap_bytes() <= MAX_SLICES && b.get(rd32(b, 16).swap_bytes() as usize..).is_none_or(thin)
}

/// Can this file's Mach-O structure be read? (not a promise that it can be signed)
pub(crate) fn readable(path: &Path) -> bool {
    File::open(path).and_then(|f| map(&f)).is_ok_and(|m| is_macho(&m) && slices(&m).is_ok())
}

pub(crate) const NO_ROOM: &str = "no room for a signature, or a damaged file";

/// Can room for a signature be made in this file? There may be some, but not enough. `cut`: there is
/// going to be room for its load command, as others are taken out.
pub(crate) fn has_room(path: &Path, cut: bool) -> bool {
    let grows = |m: &[u8], s: Slice| grow(s.of(m), &Slice { cmds_free: if cut { 16 } else { s.cmds_free }, ..s }, 0).is_some();
    File::open(path).and_then(|f| map(&f)).is_ok_and(|m| slices(&m).is_ok_and(|all| all.into_iter().all(|s| grows(&m, s))))
}

/// Is this a file that apps can load?
pub(crate) fn is_dylib(b: &[u8]) -> bool {
    is_macho(b) && slices(b).is_ok_and(|all| all.iter().all(|s| rd32(s.of(b), 12) == MH_DYLIB))
}

/// Where the signature of a file with one slice starts. Signing changes nothing between there and
/// the load commands.
pub(crate) fn code_end(b: &[u8]) -> Option<usize> {
    match &slices(b).ok()?[..] {
        [s] if s.off == 0 => Some(s.code_len),
        _ => None,
    }
}

/// The file's bytes, read as they are touched. Never written through: a full disk would then
/// kill the process instead of giving an error.
pub(crate) fn map(f: &File) -> io::Result<Mmap> {
    unsafe { MmapOptions::new().map_copy_read_only(f) }
}

/// What zsign's ZArchO::Init learns about one slice.
pub(crate) struct Slice {
    pub(crate) off: usize,
    pub(crate) len: usize,
    code_len: usize,
    space: usize, // room for the signature
    exec_seg_limit: u64,
    info_plist: Range<usize>, // the embedded __info_plist section, inside the slice
    is_execute: bool,
    /// Encrypted by the App Store
    encrypted: bool,
    pub(crate) header_size: usize,
    linkedit: Option<(usize, bool)>, // load command offset, 64-bit
    cs_cmd: Option<usize>,
    /// End of the last load command (the header may say later), and the bytes free after it up to
    /// the first section's data
    pub(crate) cmds_end: usize,
    pub(crate) cmds_free: usize,
}

impl Slice {
    pub(crate) fn of<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        &file[self.off..self.off + self.len]
    }

    /// Is the signature in __LINKEDIT, and that inside the file and the memory it maps to?
    /// iOS doesn't load the file otherwise.
    pub(crate) fn linkedit_fits(&self, file: &[u8]) -> bool {
        let s = self.of(file);
        let (Some((at, seg64)), Some(cs)) = (self.linkedit, self.cs_cmd) else { return false };
        let word = |i: usize| if seg64 { rd64(s, at + 32 + 8 * i) } else { rd32(s, at + 28 + 4 * i) as u64 };
        let (vmsize, start, size) = (word(0), word(1), word(2));
        let end = self.code_len as u64 + rd32(s, cs + 12) as u64;
        start <= self.code_len as u64 && start.checked_add(size).is_some_and(|e| end <= e && e <= self.len as u64) && size <= vmsize
    }

    /// The Info.plist in the file itself, for one without a bundle around it; mostly there is none.
    pub(crate) fn info_plist<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        &self.of(file)[self.info_plist.clone()]
    }

    /// The code and the signature behind it, if there is one.
    pub(crate) fn signed_parts<'a>(&self, file: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        let (code, rest) = self.of(file).split_at_checked(self.code_len)?;
        Some((code, &rest[..rest.len().min(rd32(code, self.cs_cmd? + 12) as usize)]))
    }
}

/// The file is untrusted: everything later code indexes by is checked here.
fn parse_slice(b: &[u8], off: usize, len: usize) -> Res<Slice> {
    let bad = || "damaged Mach-O file".to_string();
    let s = off.checked_add(len).and_then(|end| b.get(off..end)).filter(|s| s.len() >= 32).ok_or_else(bad)?;
    if len > u32::MAX as usize - 16 {
        return Err("Mach-O file over 4 GB".into());
    }
    let magic = rd32(s, 0);
    if magic != MH_MAGIC && magic != MH_MAGIC_64 {
        return Err(format!("not a little-endian Mach-O slice (magic {magic:08x})"));
    }
    let is64 = magic == MH_MAGIC_64;
    let header_size = if is64 { 32 } else { 28 };
    let ncmds = rd32(s, 16);
    let end = header_size + rd32(s, 20) as usize;
    if end > len {
        return Err(bad());
    }
    let (mut first, mut listed) = (usize::MAX, false);
    let mut sl = Slice {
        off,
        len,
        code_len: len.next_multiple_of(16),
        space: 0,
        exec_seg_limit: 0,
        info_plist: 0..0,
        is_execute: rd32(s, 12) == MH_EXECUTE,
        encrypted: false,
        header_size,
        linkedit: None,
        cs_cmd: None,
        cmds_end: 0,
        cmds_free: 0,
    };
    let mut p = header_size;
    for _ in 0..ncmds {
        if p + 8 > end {
            return Err(bad());
        }
        let (cmd, cmdsize) = (rd32(s, p), rd32(s, p + 4) as usize);
        let least = match cmd {
            LC_SEGMENT_64 => 72,
            LC_SEGMENT => 56,
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB => 24,
            LC_CODE_SIGNATURE => 16,
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => 20,
            _ => 8,
        };
        if cmdsize < least || p + cmdsize > end {
            return Err(bad());
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let seg64 = cmd == LC_SEGMENT_64;
                let name = name16(s, p + 8);
                let (nsects, sects, ssize) = if seg64 { (rd32(s, p + 64) as usize, p + 72, 80) } else { (rd32(s, p + 48) as usize, p + 56, 68) };
                if nsects > (cmdsize - least) / ssize {
                    return Err(bad());
                }
                match if seg64 { rd64(s, p + 40) } else { rd32(s, p + 32) as u64 } {
                    0 => listed |= nsects > 0,
                    start => first = first.min(start as usize),
                }
                for j in 0..nsects {
                    let offset = rd32(s, sects + ssize * j + if seg64 { 48 } else { 40 }) as usize;
                    if offset > 0 {
                        first = first.min(offset);
                    }
                }
                if name == b"__TEXT" {
                    sl.exec_seg_limit = if seg64 { rd64(s, p + 32) } else { rd32(s, p + 28) as u64 };
                    for j in 0..nsects {
                        let q = sects + ssize * j;
                        if name16(s, q) == b"__info_plist" {
                            let (size, offset) = if seg64 { (rd64(s, q + 40) as u32, rd32(s, q + 48)) } else { (rd32(s, q + 36), rd32(s, q + 40)) };
                            sl.info_plist = offset as usize..offset as usize + size as usize;
                            s.get(sl.info_plist.clone()).ok_or_else(bad)?;
                        }
                    }
                } else if name == b"__LINKEDIT" {
                    sl.linkedit = Some((p, seg64));
                }
            }
            LC_CODE_SIGNATURE => {
                sl.cs_cmd = Some(p);
                sl.code_len = rd32(s, p + 8) as usize;
                let rest = len.checked_sub(sl.code_len).filter(|_| sl.code_len >= end).ok_or_else(bad)?;
                // a header that promises more than there is must be written anew: no room
                sl.space = Some(rd32(s, p + 12) as usize).filter(|&n| n <= rest).unwrap_or(0);
            }
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => sl.encrypted = rd32(s, p + 16) != 0,
            _ => {}
        }
        p += cmdsize;
    }
    sl.cmds_end = p;
    let free = &s[p..first.clamp(p, len)];
    // packed code may have no section: then only zeros are sure to be free
    sl.cmds_free = if listed { free.len() } else { free.iter().take_while(|b| **b == 0).count() };
    Ok(sl)
}

pub(crate) fn slices(b: &[u8]) -> Res<Vec<Slice>> {
    if b.len() < 8 {
        return Err("damaged Mach-O file".into());
    }
    if rd32(b, 0) == FAT_MAGIC {
        let be = |o: usize| rd32(b, o).swap_bytes();
        let n = be(4) as usize;
        if n == 0 || n > MAX_SLICES as usize || n > (b.len() - 8) / 20 {
            return Err("damaged Mach-O file".into());
        }
        let all = (0..n).map(|i| parse_slice(b, be(8 + 20 * i + 8) as usize, be(8 + 20 * i + 12) as usize)).collect::<Res<Vec<_>>>()?;
        // slices that share bytes: signing one would break the other
        let mut taken: Vec<_> = all.iter().map(|s| (s.off, s.off + s.len)).collect();
        taken.push((0, 8 + 20 * n));
        taken.sort_unstable();
        if taken.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("damaged Mach-O file".into());
        }
        Ok(all)
    } else {
        parse_slice(b, 0, b.len()).map(|s| vec![s])
    }
}

// MARK: Editing load commands

/// The header and load commands of one slice, with the free room behind them.
pub struct Header {
    at: u64, // in the file
    size: usize, // of the Mach-O header
    pub bytes: Vec<u8>,
}

impl Header {
    /// (offset in `bytes`, command, size) of every load command. slices() has checked that they fit.
    pub fn commands(&self) -> Vec<(usize, u32, usize)> {
        let mut p = self.size;
        (0..rd32(&self.bytes, 16))
            .map(|_| {
                let c = (p, rd32(&self.bytes, p), rd32(&self.bytes, p + 4) as usize);
                p += c.2;
                c
            })
            .collect()
    }

    /// Where the last load command ends
    pub(crate) fn end(&self) -> usize {
        self.commands().last().map_or(self.size, |(at, _, size)| at + size)
    }

    /// Is there room for `more` bytes of load commands, and for the one of a signature?
    pub(crate) fn has_room(&self, more: usize) -> bool {
        let signed = self.commands().iter().any(|c| c.1 == LC_CODE_SIGNATURE);
        self.end() + more + if signed { 0 } else { 16 } <= self.bytes.len()
    }

    /// Says so in the header: `more` commands than before, ending at `end`.
    pub(crate) fn set_end(&mut self, more: i32, end: usize) {
        let n = rd32(&self.bytes, 16).wrapping_add_signed(more);
        wr32(&mut self.bytes, 16, n);
        wr32(&mut self.bytes, 20, (end - self.size) as u32);
    }
}

/// Every slice's header. None if it isn't a Mach-O file.
pub(crate) fn headers(f: &File) -> Option<Vec<Header>> {
    let m = map(f).ok()?;
    let all = slices(&m).ok()?;
    Some(all.iter().map(|s| Header { at: s.off as u64, size: s.header_size, bytes: s.of(&m)[..s.cmds_end + s.cmds_free].to_vec() }).collect())
}

/// The headers of a file that are different now, still to be written to it.
pub(crate) struct Edited {
    path: PathBuf,
    all: Vec<Header>,
}

impl Edited {
    /// `change` says whether there was room for it. Err if not in every slice.
    pub(crate) fn new(path: &Path, change: impl FnMut(&mut Header) -> bool) -> Res<Edited> {
        let bad = |what: &dyn Display| format!("{}: {what}", path.display());
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| bad(&e))?;
        let read = || headers(&file).ok_or_else(|| bad(&"damaged Mach-O file"));
        let (old, mut all) = (read()?, read()?);
        all.iter_mut().all(change).then_some(()).ok_or_else(|| bad(&"no room for another load command"))?;
        let mut old = old.into_iter();
        all.retain(|h| old.next().is_none_or(|old| old.bytes != h.bytes));
        Ok(Edited { path: path.into(), all })
    }

    /// Changes all of these files, or none if one can't be opened for that. One in which nothing is
    /// different isn't touched.
    pub(crate) fn write(files: Vec<Edited>) -> Res<()> {
        let mut open = Vec::new();
        for e in files.iter().filter(|e| !e.all.is_empty()) {
            open.push((e, files::open_to_change(&e.path).map_err(|x| format!("{}: {x}", e.path.display()))?));
        }
        open.iter().try_for_each(|(e, file)| {
            files::forget(file);
            e.all.iter().try_for_each(|h| file.write_all_at(&h.bytes, h.at)).map_err(|x| format!("{}: {x}", e.path.display()))
        })
    }
}

/// Runs `change` on the header of every slice, then writes them back; none of them if one failed.
/// This breaks the signature, if there is one.
pub fn edit(path: &Path, change: impl FnMut(&mut Header) -> bool) -> bool {
    Edited::new(path, change).is_ok_and(|e| Edited::write(vec![e]).is_ok())
}

// MARK: Signing

/// A slice with room for a signature: its new header and load commands, and its new length.
struct Grown {
    head: Vec<u8>,
    len: u32,
}

/// zsign ZArchO::ReallocCodeSignSpace: LC_CODE_SIGNATURE added if missing, __LINKEDIT made
/// longer. `s`: the slice's bytes. None if there is no place for the command, or if the file ends
/// before __LINKEDIT.
///
/// zsign gives up on a signature longer than its formula allows for, or on a file that is already
/// longer (one whose signing was cut off, or with something behind the signature); here the room
/// is what is needed, and __LINKEDIT covers all of the file.
fn grow(s: &[u8], sl: &Slice, need: usize) -> Option<Grown> {
    let (len, code) = (sl.len as u32, sl.code_len as u32);
    let room = byte_align(((code / 4096) + 1) * (20 + 32), 4096)?.checked_add(32768)?;
    let room = room.max(u32::try_from(need).ok()?.checked_next_multiple_of(4096)?);
    let new_len = code.checked_add(room)?.max(len);
    let (le, seg64) = sl.linkedit?;
    let mut h = s[..sl.cmds_end].to_vec();
    let start = if seg64 { rd64(&h, le + 40) } else { rd32(&h, le + 32) as u64 };
    let size = (new_len as u64).checked_sub(start).filter(|_| start <= code as u64)?;
    let old = if seg64 { rd64(&h, le + 32) as u32 } else { rd32(&h, le + 28) };
    // one that no file can have doesn't count
    let vmsize = old.checked_add(new_len - len).and_then(|n| byte_align(n, 4096)).unwrap_or(0).max((size as u32).checked_next_multiple_of(4096)?);
    if seg64 {
        wr64(&mut h, le + 32, vmsize as u64);
        wr64(&mut h, le + 48, size);
    } else {
        wr32(&mut h, le + 28, vmsize);
        wr32(&mut h, le + 36, size as u32);
    }
    let cs = match sl.cs_cmd {
        Some(c) => c,
        None => {
            // zsign asks for 4 bytes here but writes 16, over the start of the code
            if sl.cmds_free < 16 {
                return None;
            }
            for v in [LC_CODE_SIGNATURE, 16, code, 0] {
                h.extend_from_slice(&v.to_le_bytes());
            }
            let (n, size) = (rd32(&h, 16) + 1, h.len() - sl.header_size);
            wr32(&mut h, 16, n);
            wr32(&mut h, 20, size as u32);
            sl.cmds_end
        }
    };
    wr32(&mut h, cs + 12, new_len - code);
    Some(Grown { head: h, len: new_len })
}

/// One slice's signature, waiting for what is only known once the bundle around it is done.
struct Part<'a> {
    seal: Seal<'a>,
    /// Hashes of the pages and CRC of all code
    pages: (Vec<u8>, u32),
    /// SHA-256 of Info.plist
    info: [u8; 32],
    /// If the file has no room for the signature
    grown: Option<Grown>,
}

/// A Mach-O file that is hashed but not signed yet. Hashing is nearly all of the work, and doesn't
/// need to wait for the other files of a bundle; the signature does, because it covers their hashes.
pub struct Draft<'a> {
    path: PathBuf,
    map: Mmap,
    slices: Vec<Slice>,
    parts: Vec<Part<'a>>,
    /// The hashes of the whole signed file are wanted, for the bundle around it
    whole: bool,
    /// Those hashes up to the signature. A hash can't be split between cores and is slow on a big
    /// file, so this part is done early. Not for fat files.
    start: Option<Hasher>,
}

/// Hashes the code of a Mach-O file. Changes nothing.
/// `bundle`: bundle ID and SHA-256 of Info.plist, for a bundle's executable. Without it (a loose
/// file) the embedded Info.plist is used, or else the file's name.
pub fn draft<'a>(path: &Path, asset: &'a Asset, bundle: Option<(&str, [u8; 32])>, whole: bool) -> Res<Draft<'a>> {
    let bad = |e: io::Error| format!("{}: {e}", path.display());
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(bad)?;
    if !file.metadata().map_err(bad)?.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let map = map(&file).map_err(bad)?;
    let slices = slices(&map)?;
    let id = bundle.map(|b| b.0.to_string()).unwrap_or_else(|| {
        let id = plists::read(slices[0].info_plist(&map)).ok().and_then(|v| Some(v.as_dictionary()?.get("CFBundleIdentifier")?.as_string()?.to_string()));
        id.filter(|s| !s.is_empty() && !s.contains('\0')).unwrap_or_else(|| path.file_name().unwrap_or_default().to_string_lossy().into())
    });
    let seals = slices.iter().map(|s| Seal::new(asset, &Slip { id: &id, code_len: s.code_len as u32, exec_seg_limit: s.exec_seg_limit, is_execute: s.is_execute })).collect::<Res<Vec<_>>>()?;
    // if one slice has no room, zsign makes room in all of them; iOS wants it in __LINKEDIT
    let growing = slices.iter().zip(&seals).any(|(s, seal)| seal.size() > s.space || !s.linkedit_fits(&map));
    let early = whole && is_thin(&slices, growing);
    let (mut parts, mut start) = (Vec::new(), None);
    for (s, seal) in slices.iter().zip(seals) {
        let code = s.of(&map);
        let grown = if growing { Some(grow(code, s, seal.size()).ok_or_else(|| format!("{}: {NO_ROOM}", path.display()))?) } else { None };
        let head = grown.as_ref().map_or(&[][..], |g| &g.head);
        let begin = || {
            let mut h = Hasher::default();
            h.update(head);
            h.update(&code[head.len()..s.code_len.min(s.len)]);
            h.zeros(s.code_len.saturating_sub(s.len));
            h
        };
        let (pages, begun) = rayon::join(|| hash::pages(head, code, s.code_len), || early.then(begin));
        start = begun;
        let info = bundle.map_or_else(|| Some(s.info_plist(&map)).filter(|p| !p.is_empty()).map_or([0; 32], hash::sha256), |b| b.1);
        parts.push(Part { seal, pages, info, grown });
    }
    Ok(Draft { path: path.into(), map, slices, parts, whole, start })
}

impl Draft<'_> {
    pub fn grows(&self) -> bool {
        self.parts[0].grown.is_some()
    }

    /// Only the App Store's own signature can decrypt such a file, so it can't be loaded once it is signed.
    pub fn encrypted(&self) -> bool {
        self.slices.iter().any(|s| s.encrypted)
    }

    /// Signs every slice (zsign ZMachO::Sign). `resources`: SHA-256 of the bundle's CodeResources,
    /// zero for a loose file. Returns the hashes of the signed file, if they were asked for.
    ///
    /// Code is never rewritten: the signature goes behind it and the header is changed last. A fat
    /// file whose slices must move is built next to the old one. So a file whose signing was cut
    /// off can simply be signed again.
    pub fn sign(self, resources: [u8; 32]) -> Res<Option<Sums>> {
        let Draft { path, map, slices, parts, whole, start } = self;
        let bad = |e: io::Error| format!("{}: {e}", path.display());
        let (mut blobs, mut grown, mut crc) = (Vec::new(), Vec::new(), 0);
        for (s, p) in slices.iter().zip(parts) {
            crc = p.pages.1;
            let blob = p.seal.finish(&p.pages.0, &p.info, &resources)?;
            if s.code_len + blob.len() > p.grown.as_ref().map_or(s.len, |g| g.len as usize) {
                return Err(format!("{}: signature longer than expected", path.display()));
            }
            blobs.push(blob);
            grown.extend(p.grown);
        }
        let file = files::open_to_change(&path).map_err(bad)?;
        files::forget(&file);
        write(&path, &file, &map, &slices, &grown, &blobs).map_err(bad)?;
        if !is_thin(&slices, !grown.is_empty()) {
            return if whole { Whole::open(&path).map(|f| Some(f.hash())).map_err(bad) } else { Ok(None) };
        }
        // what follows the code in the file now: see write()
        let (s, blob) = (&slices[0], &blobs[0]);
        let end = s.code_len + blob.len();
        let behind = s.of(&map).get(end..).unwrap_or(&[]);
        let zeros = vec![0; grown.first().map_or(s.len, |g| g.len as usize) - end - behind.len()];
        let mut sums = start;
        for b in [&blob[..], behind, &zeros] {
            crc = hash::crc32(crc, b);
            sums.iter_mut().for_each(|h| h.update(b));
        }
        files::remember(&file, &file.metadata().map_err(bad)?, &Known { crc, sums: None });
        Ok(sums.map(Hasher::finish))
    }
}

/// Is the signed file one slice from its first byte to its last? (see write())
fn is_thin(slices: &[Slice], growing: bool) -> bool {
    slices.len() == 1 && (growing || slices[0].off == 0)
}

/// `grown`: empty if every signature fits where the old one was.
fn write(path: &Path, file: &File, map: &[u8], all: &[Slice], grown: &[Grown], blobs: &[Vec<u8>]) -> io::Result<()> {
    if grown.is_empty() {
        // like zsign, what is left of a longer old signature stays behind the new one
        return all.iter().zip(blobs).try_for_each(|(s, b)| file.write_all_at(b, (s.off + s.code_len) as u64));
    }
    if all.len() == 1 && all[0].off == 0 {
        return (|| {
            file.set_len(grown[0].len as u64)?;
            file.write_all_at(&blobs[0], all[0].code_len as u64)?;
            file.write_all_at(&grown[0].head, 0)
        })()
        .inspect_err(|_| {
            let _ = file.set_len(map.len() as u64);
        });
    }
    let (part, out) = files::part(path)?;
    (|| {
        out.set_permissions(file.metadata()?.permissions())?;
        // same header fields; slices at 16K steps, with zsign's extra step where they already fit
        const STEP: u64 = 16384;
        let next = |at: u64| at + STEP - at % STEP;
        let mut header = map[..8].to_vec();
        let mut at = if all.len() == 1 { 0 } else { next(8 + 20 * all.len() as u64) }; // zsign makes a one-slice fat file thin
        for (i, ((s, g), blob)) in all.iter().zip(grown).zip(blobs).enumerate() {
            header.extend_from_slice(&map[8 + 20 * i..][..8]); // CPU type and subtype
            for v in [at, g.len as u64, 14] {
                header.extend_from_slice(&u32::try_from(v).map_err(|_| io::Error::other("Mach-O file over 4 GB"))?.to_be_bytes());
            }
            out.write_all_at(&g.head, at)?;
            out.write_all_at(&s.of(map)[g.head.len()..], at + g.head.len() as u64)?;
            out.write_all_at(blob, at + s.code_len as u64)?;
            at += g.len as u64;
            if all.len() > 1 {
                at = next(at);
            }
        }
        out.set_len(at)?;
        if all.len() > 1 {
            out.write_all_at(&header, 0)?;
        }
        fs::rename(&part, path)
    })()
    .inspect_err(|_| {
        let _ = fs::remove_file(&part);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// __TEXT (one section, `room` bytes after the load commands) + __LINKEDIT
    fn sample(room: usize) -> Vec<u8> {
        let text = 32 + 152 + 72 + room;
        let mut b = vec![0u8; 20000];
        for (o, v) in [(0, MH_MAGIC_64), (12, MH_EXECUTE), (16, 2), (20, 152 + 72), (32, LC_SEGMENT_64), (36, 152), (32 + 64, 1), (32 + 72 + 48, text as u32), (184, LC_SEGMENT_64), (188, 72)] {
            wr32(&mut b, o, v);
        }
        b[40..46].copy_from_slice(b"__TEXT");
        b[104..110].copy_from_slice(b"__text");
        b[192..202].copy_from_slice(b"__LINKEDIT");
        wr64(&mut b, 184 + 40, 16384);
        b[text..].fill(0xaa);
        b
    }

    #[test]
    fn signature_command_never_covers_code() {
        for (room, fits) in [(0, false), (8, false), (15, false), (16, true), (100, true)] {
            // also if there is no section that says where the code is
            for sections in [1, 0] {
                let mut b = sample(room);
                wr32(&mut b, 32 + 64, sections);
                let out = grow(&b, &slices(&b).unwrap()[0], 5000);
                assert_eq!(out.is_some(), fits, "{room}");
                if let Some(g) = out {
                    assert_eq!(g.head.len(), 256 + 16);
                    assert!(g.len > 20000);
                }
            }
        }
    }

    #[test]
    fn damaged_files_are_errors() {
        let good = sample(100);
        for n in 0..300 {
            let _ = slices(&good[..n]);
        }
        assert!(slices(&good[..200]).is_err());
        // every header and load command field set to hostile values, thin and inside a fat file
        for o in (0..256).step_by(4) {
            for v in [0, 1, 7, 0x7fff_ffff, u32::MAX] {
                let mut b = good.clone();
                wr32(&mut b, o, v);
                let mut fat = vec![0u8; 4096];
                for (at, x) in [(0, 0xcafebabeu32), (4, 1), (16, 4096), (20, 20000)] {
                    fat[at..at + 4].copy_from_slice(&x.to_be_bytes());
                }
                fat.extend_from_slice(&b);
                for f in [b, fat] {
                    if let Ok(s) = slices(&f) {
                        let _ = grow(s[0].of(&f), &s[0], 5000);
                    }
                }
            }
        }
        // a Java class
        let mut c = vec![0u8; 6000];
        c[..8].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]);
        assert!(slices(&c).is_err());
    }
}
