//! Reading an IPA (zip): the whole directory is checked first, then every core unpacks files.
//! The archive is untrusted.

use crate::{
    files::{self, Kind, Known},
    hash::{crc32, crc32_all, Hasher},
    macho,
    sign::Res,
};
use flate2::{Decompress, FlushDecompress, Status};
use libdeflater::{DecompressionError, Decompressor};
use memmap2::{Advice, Mmap, MmapMut};
use rayon::prelude::*;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Instant,
};

/// Called with 0 to 1, never from two threads at once.
pub type Progress<'a> = Option<&'a (dyn Fn(f64) + Sync)>;

/// Buffer for unpacked data; files up to this size are unpacked in one step.
const PIECE: usize = 1 << 20;

pub(crate) struct Entry<'a> {
    /// Path below the destination, checked: no `..`, no empty parts
    pub(crate) rel: Vec<u8>,
    pub(crate) kind: Kind,
    pub(crate) size: u64,
    pub(crate) data: &'a [u8],
    pub(crate) deflated: bool,
    pub(crate) crc: u32,
    mode: u32,
}

impl Entry<'_> {
    pub(crate) fn name(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.rel)
    }

    /// Unpacks a deflated entry into `out`, which has the promised size.
    fn inflate(&self, with: &mut Decompressor, out: &mut [u8]) -> Res<()> {
        match with.deflate_decompress(self.data, out) {
            Ok(n) if n == out.len() => Ok(()),
            Ok(_) | Err(DecompressionError::InsufficientSpace) => Err(self.mismatch()),
            Err(_) => Err(format!("Corrupt data: {}", self.name())),
        }
    }

    fn unwritten(&self, e: io::Error) -> String {
        format!("Write failed: {}: {e}", self.name())
    }

    fn mismatch(&self) -> String {
        format!("Checksum mismatch: {}", self.name())
    }
}

fn int(b: &[u8], at: usize, len: usize) -> Option<u64> {
    Some(b.get(at..at.checked_add(len)?)?.iter().rev().fold(0, |n, &x| n << 8 | x as u64))
}

/// The name as a path below the destination, and whether it says "folder". `windows`: a `\` stands
/// between folders; elsewhere it is a letter.
/// None for names that would leave it, or are longer than any system takes.
fn clean(name: &[u8], windows: bool) -> Option<(Vec<u8>, bool)> {
    if name.len() > 4096 {
        return None;
    }
    let name: Vec<u8> = name.iter().map(|&b| if b == b'\\' && windows { b'/' } else { b }).collect();
    let parts: Vec<&[u8]> = name.split(|&b| b == b'/').filter(|p| !p.is_empty() && *p != b".").collect();
    if name.starts_with(b"/") || name.contains(&0) || parts.contains(&&b".."[..]) {
        return None;
    }
    Some((parts.join(&b'/'), name.ends_with(b"/")))
}

/// A name that isn't UTF-8 is in the character set of old PCs, says the zip format. Often it is in
/// some other one (Windows tools write the user's own), but it is a valid name this way: a phone
/// can't create the file otherwise, and a signature can't list it.
fn from_cp437(name: &[u8]) -> Vec<u8> {
    const UPPER: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";
    let char = |&b: &u8| if b < 0x80 { b as char } else { UPPER.chars().nth(b as usize - 0x80).unwrap_or('_') };
    name.iter().map(char).collect::<String>().into_bytes()
}

/// Every entry of the archive; the last one if a name comes twice.
pub(crate) fn entries(m: &[u8]) -> Res<Vec<Entry<'_>>> {
    let end = (m.len().saturating_sub(22 + 65535)..(m.len() + 1).saturating_sub(22)).rev().find(|&i| m[i..].starts_with(b"PK\x05\x06")).ok_or("Not a zip file")?;
    let all = directory(m, end).ok_or("Damaged zip file: bad end record")??;
    if all.iter().try_fold(0u64, |n, e| n.checked_add(e.data.len() as u64)).is_none_or(|n| n > m.len() as u64) {
        return Err("Damaged zip file: entries overlap".into()); // a small file that unpacks to a huge one
    }
    let last: HashMap<&[u8], usize> = all.iter().enumerate().map(|(i, e)| (&e.rel[..], i)).collect();
    if last.len() == all.len() {
        return Ok(all);
    }
    let keep: HashSet<usize> = last.into_values().collect();
    Ok(all.into_iter().enumerate().filter(|(i, _)| keep.contains(i)).map(|(_, e)| e).collect())
}

/// None: the end records are damaged.
fn directory(m: &[u8], end: usize) -> Option<Res<Vec<Entry<'_>>>> {
    const MAX: u64 = 0xffff_ffff;
    let (mut count, mut size, mut at) = (int(m, end + 10, 2)?, int(m, end + 12, 4)?, int(m, end + 16, 4)?);
    let locator = end.checked_sub(20).filter(|&i| m[i..].starts_with(b"PK\x06\x07"));
    if let (Some(locator), true) = (locator, count == 0xffff || size == MAX || at == MAX) {
        let z = usize::try_from(int(m, locator + 8, 8)?).ok()?;
        m.get(z..)?.strip_prefix(b"PK\x06\x06")?;
        (count, size, at) = (int(m, z + 32, 8)?, int(m, z + 40, 8)?, int(m, z + 48, 8)?);
    }
    let mut dir = m.get(usize::try_from(at).ok()?..usize::try_from(at.checked_add(size)?).ok()?)?;
    let (mut out, mut found) = (Vec::new(), 0u64);
    while !dir.is_empty() {
        found += 1;
        let (h, rest) = match record(dir) {
            Some(x) => x,
            None => return Some(Err("Damaged zip file: bad directory".into())),
        };
        dir = rest;
        let mut name = &h[46..46 + int(h, 28, 2)? as usize];
        let (mut packed, mut size, mut at) = (int(h, 20, 4)?, int(h, 24, 4)?, int(h, 42, 4)?);
        let mut x = &h[46 + name.len()..][..int(h, 30, 2)? as usize];
        while let (Some(id), Some(body)) = (int(x, 0, 2), int(x, 2, 2).and_then(|n| x.get(4..4 + n as usize))) {
            // zip64: the values that don't fit, in this order
            let mut q = 0;
            for v in [&mut size, &mut packed, &mut at] {
                if id == 1 && *v == MAX {
                    *v = int(body, q, 8).unwrap_or(MAX);
                    q += 8;
                }
            }
            // the name in UTF-8, if this is still the name that it was written for
            if id == 0x7075 && int(body, 1, 4) == Some(crc32(0, name).into()) {
                name = &body[5..];
            }
            x = &x[4 + body.len()..];
        }
        let shown = String::from_utf8_lossy(name);
        let unix = matches!(h[5], 3 | 19); // made on Unix or macOS, or says so
        let Some((mut rel, slash)) = clean(name, !unix || !name.contains(&b'/')) else { return Some(Err(format!("Unsafe path in archive: {shown}"))) };
        if std::str::from_utf8(&rel).is_err() {
            rel = from_cp437(&rel);
        }
        if rel.is_empty() || rel.starts_with(b"__MACOSX") {
            continue;
        }
        let attributes = int(h, 38, 4)? as u32;
        let mode = if unix { attributes >> 16 } else { 0 };
        let format = mode & libc::S_IFMT as u32;
        let kind = if slash || format == libc::S_IFDIR as u32 || (attributes & 0x10 != 0 && size == 0) {
            Kind::Dir
        } else if format == libc::S_IFLNK as u32 {
            Kind::Link
        } else {
            Kind::File
        };
        let (method, mut data) = (int(h, 10, 2)?, &[][..]);
        if kind != Kind::Dir {
            if h[8] & 1 != 0 {
                return Some(Err("Encrypted entries are not supported".into()));
            }
            if method != 0 && method != 8 {
                return Some(Err(format!("Unsupported compression method {method}: {shown}")));
            }
            let body = (|| {
                // the local header's name and extra lengths can differ from the directory's
                let l = m.get(usize::try_from(at).ok()?..)?;
                l.strip_prefix(b"PK\x03\x04")?;
                l.get(30 + (int(l, 26, 2)? + int(l, 28, 2)?) as usize..)?.get(..usize::try_from(packed).ok()?)
            })();
            match body {
                // deflate can't make anything more than 1032 times smaller
                Some(b) if packed == size || (method == 8 && size / 1032 <= packed) => data = b,
                _ => return Some(Err(format!("Damaged zip file: {shown}"))),
            }
        }
        // some tools say "deflated" for empty files too, without the two bytes that would be
        out.push(Entry { rel, kind, size, data, deflated: method == 8 && !data.is_empty(), crc: int(h, 16, 4)? as u32, mode });
    }
    // some tools write more than 65535 entries without zip64, and the count without its upper bits
    if found & 0xffff != count & 0xffff {
        return Some(Err("Damaged zip file: wrong number of entries".into()));
    }
    Some(Ok(out))
}

/// Splits the next directory record off, whole.
fn record(d: &[u8]) -> Option<(&[u8], &[u8])> {
    d.strip_prefix(b"PK\x01\x02")?;
    let len = 46 + int(d, 28, 2)? + int(d, 30, 2)? + int(d, 32, 2)?;
    d.split_at_checked(len as usize)
}

/// What unpacking needs, kept from entry to entry.
pub(crate) struct Unpacker {
    /// Unpacks piece by piece
    inflate: Decompress,
    /// Faster, but needs room for all of the output at once
    whole: Decompressor,
    now: Vec<u8>,
    next: Vec<u8>,
}

impl Unpacker {
    pub(crate) fn new() -> Unpacker {
        Unpacker { inflate: Decompress::new(false), whole: Decompressor::new(), now: vec![0; PIECE], next: Vec::new() }
    }

    /// Hands the entry's bytes to `sink` in pieces. An error if they don't have the promised size and CRC.
    pub(crate) fn run(&mut self, e: &Entry, sink: &mut (dyn FnMut(&[u8]) -> io::Result<()> + Send)) -> Res<()> {
        let failed = |x: io::Error| e.unwritten(x);
        let (mut crc, mut done) = (0, 0u64);
        if !e.deflated {
            for piece in e.data.chunks(PIECE) {
                crc = crc32(crc, piece);
                sink(piece).map_err(failed)?;
            }
            done = e.data.len() as u64;
        } else if e.size <= PIECE as u64 {
            let out = &mut self.now[..e.size as usize];
            e.inflate(&mut self.whole, out)?;
            crc = crc32(0, out);
            sink(out).map_err(failed)?;
            done = e.size;
        } else {
            self.inflate.reset(false);
            let mut input = e.data;
            let corrupt = || format!("Corrupt data: {}", e.name());
            let mut step = |out: &mut [u8]| -> Option<(usize, bool)> {
                let mut n = 0;
                loop {
                    let (i, o) = (self.inflate.total_in(), self.inflate.total_out());
                    let status = self.inflate.decompress(input, &mut out[n..], FlushDecompress::None).ok()?;
                    let (used, made) = ((self.inflate.total_in() - i) as usize, (self.inflate.total_out() - o) as usize);
                    input = &input[used..];
                    n += made;
                    // the end, cut off (caught below), or a full buffer
                    if status == Status::StreamEnd || used + made == 0 || n == out.len() {
                        return Some((n, status == Status::StreamEnd || used + made == 0));
                    }
                }
            };
            self.next.resize(PIECE, 0);
            let (mut n, mut last) = step(&mut self.now).ok_or_else(corrupt)?;
            loop {
                done += n as u64;
                if done > e.size {
                    break; // more than promised: a zip bomb
                }
                let piece = &self.now[..n];
                let mut consume = || {
                    crc = crc32(crc, piece);
                    sink(piece).map_err(failed)
                };
                if last {
                    consume()?;
                    break;
                }
                // unpack the next piece while this one is written
                let (r, more) = rayon::join(consume, || step(&mut self.next));
                r?;
                (n, last) = more.ok_or_else(corrupt)?;
                std::mem::swap(&mut self.now, &mut self.next);
            }
        }
        if done != e.size || crc != e.crc { Err(e.mismatch()) } else { Ok(()) }
    }

    fn is_macho(&mut self, e: &Entry) -> bool {
        if !e.deflated {
            return macho::is_macho(e.data);
        }
        let mut head = [0; 20];
        self.inflate.reset(false);
        self.inflate.decompress(e.data, &mut head, FlushDecompress::None).is_ok() && macho::is_macho(&head[..self.inflate.total_out() as usize])
    }
}

/// Calls back at most once per percent, but not at the end: that is when everything is done.
struct Meter<'a> {
    progress: Progress<'a>,
    total: u64,
    state: Mutex<(u64, u64)>, // done, last percent
}

impl Meter<'_> {
    fn add(&self, n: u64) {
        let Some(report) = self.progress else { return };
        let mut s = self.state.lock().unwrap();
        s.0 += n;
        let part = (s.0 as f64 / self.total.max(1) as f64).min(1.0);
        if part < 1.0 && (part * 100.0) as u64 > s.1 {
            s.1 = (part * 100.0) as u64;
            report(part);
        }
    }
}

/// Unpacks an IPA (or any zip) into `dest` on every core. Returns a one-line
/// account of times. What it leaves behind after an error is up to the caller.
pub fn extract(zip: &Path, dest: &Path, progress: Progress) -> Res<String> {
    let start = Instant::now();
    let f = File::open(zip).map_err(|e| format!("Can't open archive: {e}"))?;
    let m = unsafe { Mmap::map(&f) }.map_err(|e| format!("Can't read archive: {e}"))?;
    let entries = entries(&m)?;

    // folders first, one depth at a time; each must be a real folder, not a link to somewhere else
    fs::create_dir_all(dest).map_err(|e| format!("Can't create {}: {e}", dest.display()))?;
    let mut folders = HashSet::new();
    for e in &entries {
        let mut p = &e.rel[..];
        if e.kind == Kind::Dir {
            folders.insert(p);
        }
        while let Some(i) = p.iter().rposition(|&b| b == b'/') {
            p = &p[..i];
            if !folders.insert(p) {
                break;
            }
        }
    }
    let count = folders.len();
    let mut depths: BTreeMap<usize, Vec<&[u8]>> = BTreeMap::new();
    for rel in folders {
        depths.entry(rel.iter().filter(|&&b| b == b'/').count()).or_default().push(rel);
    }
    for depth in depths.values() {
        depth.par_iter().try_for_each(|rel| {
            let p = dest.join(OsStr::from_bytes(rel));
            match fs::DirBuilder::new().mode(0o755).create(&p) {
                Err(e) if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) => Err(format!("Can't create folder {}: {e}", String::from_utf8_lossy(rel))),
                _ => Ok(()),
            }
        })?;
    }

    let made = start.elapsed().as_secs_f64();

    // files on every core, biggest first so none is left for the end
    let mut order: Vec<&Entry> = entries.iter().filter(|e| e.kind == Kind::File).collect();
    order.sort_by_key(|e| Reverse(e.size));
    let total = order.iter().fold(0u64, |n, e| n.saturating_add(e.size));
    let job = Job { zip: &m, dest, meter: Meter { progress, total, state: Mutex::new((0, 0)) }, times: Default::default() };
    let spare = Mutex::new(Vec::new());
    order.iter().par_bridge().try_for_each(|e| {
        let mut u = spare.lock().unwrap().pop().unwrap_or_else(Unpacker::new);
        let r = job.file(&mut u, e);
        spare.lock().unwrap().push(u);
        r
    })?;

    // links last, so nothing is ever written through one
    let mut u = Unpacker::new();
    let mut left_out = String::new();
    for e in entries.iter().filter(|e| e.kind == Kind::Link) {
        let mut target = Vec::new();
        if e.size > 4096 {
            return Err(format!("Symlink target too long: {}", e.name()));
        }
        u.run(e, &mut |p| {
            target.extend_from_slice(p);
            Ok(())
        })?;
        if stays_inside(&e.rel, &target) {
            let p = dest.join(OsStr::from_bytes(&e.rel));
            let _ = fs::remove_file(&p);
            std::os::unix::fs::symlink(OsStr::from_bytes(&target), &p).map_err(|x| format!("Can't create symlink {}: {x}", e.name()))?;
        } else {
            left_out += &format!("; link to somewhere else left out: {}", e.name());
        }
    }
    files::next_tick(dest);
    if let Some(report) = progress {
        report(1.0);
    }
    let [create, unpack, finish, slowest] = job.times.map(|t| t.into_inner() as f64 / 1e9);
    Ok(format!(
        "folders {made:.2} ({count}), files {:.2} ({}, {} MB; slowest {slowest:.2}; CPU: create {create:.2}, unpack {unpack:.2}, finish {finish:.2}){left_out}",
        start.elapsed().as_secs_f64() - made,
        order.len(),
        total >> 20,
    ))
}

struct Job<'a> {
    zip: &'a Mmap,
    dest: &'a Path,
    meter: Meter<'a>,
    /// Nanoseconds spent on creating, unpacking and finishing files, on all cores together; and on
    /// inflating the slowest file
    times: [AtomicU64; 4],
}

impl Job<'_> {
    fn file(&self, u: &mut Unpacker, e: &Entry) -> Res<()> {
        let start = Instant::now();
        let path = self.dest.join(OsStr::from_bytes(&e.rel));
        let failed = |x: io::Error| format!("Can't create {}: {x}", e.name());
        let mode = if e.mode & 0o777 != 0 { e.mode & 0o777 | 0o600 } else { 0o644 };
        let create = || OpenOptions::new().read(true).write(true).create_new(true).mode(mode).open(&path);
        let mut f = match create() {
            Err(x) if x.kind() == io::ErrorKind::AlreadyExists => fs::remove_file(&path).and_then(|_| create()),
            r => r,
        }
        .map_err(failed)?;
        if e.data.len() > PIECE {
            let _ = self.zip.advise_range(Advice::Sequential, e.data.as_ptr() as usize - self.zip.as_ptr() as usize, e.data.len());
        }
        let created = start.elapsed();
        // hashes for signing, while the bytes are at hand; a Mach-O file will change, so not for those
        let mut hasher = (!u.is_macho(e)).then(Hasher::default);
        if hasher.is_none() && e.deflated && e.size > PIECE as u64 && reserve(&f, e.size).map_err(|x| e.unwritten(x))? {
            // Unpacking can't be split between cores, and an app's executable is often half of the
            // app: so the fast way for that one, straight into the file.
            let mut out = unsafe { MmapMut::map_mut(&f) }.map_err(failed)?;
            let t = Instant::now();
            e.inflate(&mut u.whole, &mut out)?;
            self.times[3].fetch_max(t.elapsed().as_nanos() as u64, Relaxed);
            if crc32_all(&out) != e.crc {
                return Err(e.mismatch());
            }
            self.meter.add(e.size);
        } else {
            u.run(e, &mut |p| {
                if let Some(h) = &mut hasher {
                    h.update(p);
                }
                self.meter.add(p.len() as u64);
                f.write_all(p)
            })?;
        }
        let unpacked = start.elapsed();
        // on the open file, not by path: with 15000 files on iOS each lookup counts
        let meta = f.metadata().map_err(failed)?;
        if e.mode & 0o777 != 0 && meta.permissions().mode() & 0o777 != mode {
            let _ = f.set_permissions(fs::Permissions::from_mode(mode)); // the umask took bits away
        }
        files::remember(&f, &meta, &Known { crc: e.crc, sums: hasher.map(Hasher::finish) });
        drop(f);
        let all = start.elapsed();
        for (sum, t) in self.times.iter().zip([created, unpacked - created, all - unpacked]) {
            sum.fetch_add(t.as_nanos() as u64, Relaxed);
        }
        Ok(())
    }
}

/// Sets a new file's length and makes sure of the space for it, so that it can be written through a
/// mapping: a full disk is an error here, but would kill the process there.
/// False if the file system can't promise that.
fn reserve(f: &File, size: u64) -> io::Result<bool> {
    let size = size as libc::off_t;
    #[cfg(target_vendor = "apple")]
    let error = {
        let mut want = libc::fstore_t { fst_flags: libc::F_ALLOCATEALL, fst_posmode: libc::F_PEOFPOSMODE, fst_offset: 0, fst_length: size, fst_bytesalloc: 0 };
        let failed = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_PREALLOCATE, &mut want) } == -1 || unsafe { libc::ftruncate(f.as_raw_fd(), size) } == -1;
        if failed { io::Error::last_os_error().raw_os_error().unwrap_or(0) } else { 0 }
    };
    #[cfg(not(target_vendor = "apple"))]
    let error = unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, size) };
    match error {
        0 => Ok(true),
        libc::ENOSPC | libc::EDQUOT | libc::EFBIG | libc::EIO => Err(io::Error::from_raw_os_error(error)),
        _ => Ok(false),
    }
}

/// Does a link's target, seen from the link's folder, stay inside the destination?
/// `..` is only allowed before the first name: after a name (which may be another link, e.g.
/// `a -> ..` then `b -> a/../x`) the text no longer says where it really goes. The link's own
/// folders are real ones, so leading `..` is exact.
fn stays_inside(link: &[u8], target: &[u8]) -> bool {
    if target.is_empty() || target[0] == b'/' || target.contains(&0) {
        return false;
    }
    let mut up = link.iter().filter(|&&b| b == b'/').count();
    let mut named = false;
    for part in target.split(|&b| b == b'/') {
        if part == b".." {
            if named || up == 0 {
                return false;
            }
            up -= 1;
        } else if !part.is_empty() && part != b"." {
            named = true;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_other_character_sets() {
        assert_eq!(from_cp437(b"a/\x80\xe1\xff.txt"), "a/Çß\u{a0}.txt".as_bytes());
        for b in 0x80..=0xff {
            assert_ne!(from_cp437(&[b]), b"_", "{b}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(clean(b"Payload/./A.app//x", true), Some((b"Payload/A.app/x".to_vec(), false)));
        assert_eq!(clean(b"a\\b\\", true), Some((b"a/b".to_vec(), true)));
        assert_eq!(clean(b"a/..\\b\\", false), Some((b"a/..\\b\\".to_vec(), false)));
        for bad in [&b"/etc/passwd"[..], b"Payload/../../x", b"..", b"a\\..\\b", b"a\0b", &[b'a'; 5000]] {
            assert!(clean(bad, true).is_none(), "{bad:?}");
        }
        assert!(stays_inside(b"Payload/A.app/Frameworks/F.framework/Current", b"../F.framework/A"));
        assert!(stays_inside(b"Payload/A.app/F/Current", b"../F/Versions/A"));
        assert!(!stays_inside(b"Payload/link", b"../../outside"));
        assert!(!stays_inside(b"Payload/link", b"/etc"));
        assert!(!stays_inside(b"Payload/A.app/b", b"a/../../x")); // `a` may itself be a link
    }
}
