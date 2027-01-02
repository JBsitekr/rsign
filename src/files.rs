//! Listing an app folder once, and the checksums kept with unchanged files.

use crate::{
    hash::{self, Sums},
    macho,
    sign::Res,
};
use memmap2::Mmap;
use rayon::prelude::*;
use std::{
    cmp::Ordering,
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    ops::Deref,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering::Relaxed},
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    File,
    Dir,
    Link,
}

/// Which entries need their size, mode and times (one more system call each).
#[derive(Clone, Copy, PartialEq)]
pub enum Stat {
    None,
    Files,
    All,
}

#[derive(Debug)]
pub struct Item {
    /// Path below the listed folder, parts joined by `/`
    pub rel: Vec<u8>,
    pub kind: Kind,
    pub mode: u32,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}

impl Item {
    pub fn path(&self, root: &Path) -> std::path::PathBuf {
        root.join(OsStr::from_bytes(&self.rel))
    }
}

/// Everything below `root`: folders before their contents, names in byte order. Links are listed,
/// not followed; sockets and the like are left out. Reads one depth at a time on every core:
/// on a phone the calls per folder and file cost more than the hashing they are for.
pub fn tree(root: &Path, stat: Stat) -> Res<Vec<Item>> {
    let mut out: Vec<Item> = Vec::new();
    let mut depth = vec![Vec::new()];
    while !depth.is_empty() {
        let found: Vec<Res<Vec<Item>>> = depth.par_iter().map(|d| folder(root, d, stat)).collect();
        depth.clear();
        for items in found {
            for i in items? {
                if i.kind == Kind::Dir {
                    depth.push(i.rel.clone());
                }
                out.push(i);
            }
        }
    }
    out.par_sort_unstable_by(|a, b| by_path(&a.rel, &b.rel));
    Ok(out)
}

/// The order of `tree`: `/` before any other byte, so a folder's contents follow it directly.
pub fn by_path(a: &[u8], b: &[u8]) -> Ordering {
    let n = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let at = |s: &[u8]| s.get(n).map(|&c| if c == b'/' { 0 } else { c });
    at(a).cmp(&at(b))
}

fn folder(root: &Path, rel: &[u8], stat: Stat) -> Res<Vec<Item>> {
    let dir = root.join(OsStr::from_bytes(rel));
    let bad = |e: io::Error| format!("can't read folder {}: {e}", dir.display());
    let entries = fs::read_dir(&dir).map_err(bad)?.collect::<Result<Vec<_>, _>>().map_err(bad)?;
    entries
        .par_iter()
        .with_min_len(32)
        .filter_map(|e| {
            let t = match e.file_type() {
                Ok(t) => t,
                Err(x) => return Some(Err(bad(x))),
            };
            let kind = if t.is_dir() {
                Kind::Dir
            } else if t.is_symlink() {
                Kind::Link
            } else if t.is_file() {
                Kind::File
            } else {
                return None;
            };
            let name = e.file_name();
            let mut path = Vec::with_capacity(rel.len() + 1 + name.len());
            path.extend_from_slice(rel);
            if !rel.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name.as_bytes());
            let mut i = Item { rel: path, kind, mode: 0, size: 0, mtime: 0, mtime_nsec: 0 };
            if stat == Stat::All || (stat == Stat::Files && kind == Kind::File) {
                match e.metadata() {
                    Ok(m) => (i.mode, i.size, i.mtime, i.mtime_nsec) = (m.mode(), m.len(), m.mtime(), m.mtime_nsec()),
                    Err(x) => return Some(Err(bad(x))),
                }
            }
            Some(Ok(i))
        })
        .collect()
}

/// Bytes in memory. Small files are read, big ones mapped (a mapping costs more than a small read).
pub enum Bytes<'a> {
    Own(Vec<u8>),
    Map(Mmap),
    Lent(&'a [u8]),
}

impl Deref for Bytes<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Own(v) => v,
            Bytes::Map(m) => m,
            Bytes::Lent(b) => b,
        }
    }
}

/// An open file with all of its bytes.
pub struct Whole {
    file: File,
    pub(crate) meta: Metadata,
    pub bytes: Bytes<'static>,
}

impl Deref for Whole {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Whole {
    /// Only regular files: a link in an app can lead to a device, which has no end, or to a pipe,
    /// which would keep us waiting.
    pub fn open(path: &Path) -> io::Result<Whole> {
        let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        let bytes = if meta.len() <= 256 << 10 {
            let mut v = vec![0; meta.len() as usize];
            file.read_exact(&mut v)?;
            Bytes::Own(v)
        } else {
            Bytes::Map(macho::map(&file)?)
        };
        Ok(Whole { file, meta, bytes })
    }

    pub fn is_macho(&self) -> bool {
        macho::is_macho(self)
    }

    /// Hashes all of it, and remembers the result with the file.
    pub fn hash(&self) -> Sums {
        let (sums, crc) = if self.len() < 1 << 20 { (hash::sums(self), hash::crc32(0, self)) } else { rayon::join(|| hash::sums(self), || hash::crc32_all(self)) };
        self.remember(crc, (!self.is_macho()).then_some(sums));
        sums
    }

    pub fn remember(&self, crc: u32, sums: Option<Sums>) {
        remember(&self.file, &self.meta, &Known { crc, sums });
    }
}

/// When a file was changed: seconds and nanoseconds.
fn time(m: &Metadata) -> (i64, i64) {
    (m.mtime(), m.mtime_nsec())
}

/// Has a file still this size and time?
pub(crate) fn same(m: &Metadata, size: u64, time: (i64, i64)) -> bool {
    (m.len(), self::time(m)) == (size, time)
}

/// Deletes a file; true if there was one.
pub fn remove(path: &Path) -> Res<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Puts a new file at `path`. What was there is deleted, not opened: it may be a link to somewhere
/// else (the app being signed is untrusted), or read-only.
pub fn write_nofollow(path: &Path, data: &[u8]) -> Res<()> {
    remove(path)?;
    let new = OpenOptions::new().write(true).create_new(true).open(path);
    new.and_then(|mut f| f.write_all(data)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Start of the name of a file that is being built next to the one it will replace.
const PART: &str = ".rsign-";

/// A new file next to `path`, which it will replace when it is complete. Its name is short, and nothing
/// else had it, not even a link that came with the app.
pub(crate) fn part(path: &Path) -> io::Result<(PathBuf, File)> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let part = path.with_file_name(format!("{PART}{}-{}", std::process::id(), NEXT.fetch_add(1, Relaxed)));
        match File::create_new(&part) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            new => return Ok((part, new?)),
        }
    }
}

/// Is this the name of one that was left behind?
pub(crate) fn is_part(name: &[u8]) -> bool {
    let number = |n: &str| n.parse::<u32>().is_ok_and(|v| v.to_string() == n);
    std::str::from_utf8(name).ok().and_then(|n| n.strip_prefix(PART)?.split_once('-')).is_some_and(|(process, n)| number(process) && number(n))
}

/// Like write_nofollow, but the old file stays until all of the new one is written.
pub(crate) fn replace(path: &Path, data: &[u8]) -> Res<()> {
    let bad = |e: io::Error| format!("{}: {e}", path.display());
    let (part, mut file) = part(path).map_err(bad)?;
    file.write_all(data).and_then(|_| fs::rename(&part, path)).map_err(|e| {
        let _ = fs::remove_file(&part);
        bad(e)
    })
}

/// Opens a file to change it, but not through a link. A read-only one is made writable first, and one
/// that has other names too (hard links, maybe outside of the app) is replaced by a copy.
pub fn open_to_change(path: &Path) -> io::Result<File> {
    let open = || OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW).open(path);
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.nlink() > 1) {
        let (part, _) = part(path)?;
        fs::copy(path, &part).and_then(|_| fs::rename(&part, path)).inspect_err(|_| drop(fs::remove_file(&part)))?;
    }
    open().or_else(|e| {
        if e.kind() != io::ErrorKind::PermissionDenied {
            return Err(e);
        }
        let mode = fs::metadata(path)?.mode();
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o200))?;
        open()
    })
}

// MARK: Checksums kept in an extended attribute

/// Checksums of a file, from when all of its bytes last passed through rsign.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Known {
    pub crc: u32,
    /// None for Mach-O files: signing changes them anyway
    pub sums: Option<Sums>,
}

#[cfg(target_vendor = "apple")]
const ATTR: &std::ffi::CStr = c"rsum";
#[cfg(not(target_vendor = "apple"))]
const ATTR: &std::ffi::CStr = c"user.rsum";

/// CRC, size, modification time (seconds, nanoseconds), 4 bytes each; then SHA-1 and SHA-256 if
/// known. Name and length are what still fits into an ext4 inode: one byte more, and Linux
/// allocates a block for every file.
const SHORT: usize = 16;
const FULL: usize = SHORT + 20 + 32;

fn stamp(crc: u32, size: u64, mtime: i64, nsec: i64) -> [u8; SHORT] {
    let mut r = [0u8; SHORT];
    for (to, v) in r.as_chunks_mut().0.iter_mut().zip([crc, size as u32, mtime as u32, nsec as u32]) {
        *to = v.to_le_bytes();
    }
    r
}

/// Remembers `k` for the file as it was at `m`. Failure only costs time later.
pub fn remember(f: &File, m: &Metadata, k: &Known) {
    if m.nlink() > 1 {
        return; // the file may have another name outside of the app
    }
    let mut r = stamp(k.crc, m.len(), m.mtime(), m.mtime_nsec()).to_vec();
    if let Some((a, b)) = &k.sums {
        r.extend_from_slice(a);
        r.extend_from_slice(b);
    }
    unsafe {
        #[cfg(target_vendor = "apple")]
        libc::fsetxattr(f.as_raw_fd(), ATTR.as_ptr(), r.as_ptr().cast(), r.len(), 0, 0);
        #[cfg(not(target_vendor = "apple"))]
        libc::fsetxattr(f.as_raw_fd(), ATTR.as_ptr(), r.as_ptr().cast(), r.len(), 0);
    }
}

/// Drops what is known about a file that is about to change. Size and time would give it away too,
/// but on some file systems the clock behind them only ticks every few milliseconds.
pub fn forget(f: &File) {
    unsafe {
        #[cfg(target_vendor = "apple")]
        libc::fremovexattr(f.as_raw_fd(), ATTR.as_ptr(), 0);
        #[cfg(not(target_vendor = "apple"))]
        libc::fremovexattr(f.as_raw_fd(), ATTR.as_ptr());
    }
}

/// Returns when the clock of the file system has moved on. If somebody changes a file after that, its
/// time shows it, even if the checksums were kept just now. Mostly it has moved already, but in Linux
/// before 6.13 it ticks every few milliseconds. `path`, on that file system, gets a new time.
pub(crate) fn next_tick(path: &Path) {
    let touch = || {
        let f = File::open(path).ok()?;
        let done = unsafe { libc::futimens(f.as_raw_fd(), std::ptr::null()) } == 0;
        f.metadata().ok().filter(|_| done).map(|m| time(&m))
    };
    let first = touch();
    // the slowest clocks tick every two seconds
    for _ in 0..2000 {
        if first.is_none() || touch() != first {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What is known about the file at `path`, if its size and time are still those it was recorded with.
pub fn recall(path: &Path, i: &Item) -> Option<Known> {
    let p = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut r = [0u8; FULL];
    let n = unsafe {
        #[cfg(target_vendor = "apple")]
        let n = libc::getxattr(p.as_ptr(), ATTR.as_ptr(), r.as_mut_ptr().cast(), FULL, 0, libc::XATTR_NOFOLLOW);
        #[cfg(not(target_vendor = "apple"))]
        let n = libc::lgetxattr(p.as_ptr(), ATTR.as_ptr(), r.as_mut_ptr().cast(), FULL);
        n
    };
    let crc = u32::from_le_bytes(r[..4].try_into().unwrap());
    if (n != SHORT as isize && n != FULL as isize) || r[..SHORT] != stamp(crc, i.size, i.mtime, i.mtime_nsec) {
        return None;
    }
    let sums = (n == FULL as isize).then(|| (r[SHORT..SHORT + 20].try_into().unwrap(), r[SHORT + 20..].try_into().unwrap()));
    Some(Known { crc, sums })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fresh folder, deleted when dropped.
    pub(crate) struct Tmp(pub PathBuf);
    impl Tmp {
        pub(crate) fn new() -> Tmp {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let d = std::env::temp_dir().join(format!("rsign-test-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Not even in the way are files that have the next names already, or links.
    #[test]
    fn unfinished_files_have_names_of_their_own() {
        let t = Tmp::new();
        let (first, _) = part(&t.0.join("x")).unwrap();
        let n: u32 = first.to_str().unwrap().rsplit('-').next().unwrap().parse().unwrap();
        fs::write(t.0.join("outside"), "theirs").unwrap();
        let taken: Vec<PathBuf> = (n + 1..n + 200).map(|n| t.0.join(format!("{PART}{}-{n}", std::process::id()))).collect();
        for (i, p) in taken.iter().enumerate() {
            if i % 2 == 0 { std::os::unix::fs::symlink("outside", p).unwrap() } else { fs::write(p, "theirs").unwrap() }
        }
        replace(&t.0.join("x"), b"new").unwrap();
        assert_eq!(fs::read(t.0.join("x")).unwrap(), b"new");
        assert!(taken.iter().all(|p| fs::read(p).unwrap() == b"theirs"));
        for (name, ours) in [(".rsign-12-0", true), (".rsign-2026", false), (".rsign---", false), (".rsign-1-", false), (".rsign-1-2-3", false), ("rsign-1-2", false)] {
            assert_eq!(is_part(name.as_bytes()), ours, "{name}");
        }
    }

    #[test]
    fn tree_order_and_kinds() {
        let t = Tmp::new();
        for d in ["a", "a.b", "ab/x"] {
            fs::create_dir_all(t.0.join(d)).unwrap();
        }
        for f in ["a/z", "a.b/y", "ab/x/w", "a-c", "b"] {
            fs::write(t.0.join(f), f).unwrap();
        }
        std::os::unix::fs::symlink("a", t.0.join("link")).unwrap();
        let got: Vec<(String, Kind)> = tree(&t.0, Stat::All).unwrap().iter().map(|i| (String::from_utf8(i.rel.clone()).unwrap(), i.kind)).collect();
        let want = [("a", Kind::Dir), ("a/z", Kind::File), ("a-c", Kind::File), ("a.b", Kind::Dir), ("a.b/y", Kind::File), ("ab", Kind::Dir), ("ab/x", Kind::Dir), ("ab/x/w", Kind::File), ("b", Kind::File), ("link", Kind::Link)];
        assert_eq!(got, want.map(|(n, k)| (n.to_string(), k)));
        assert!(tree(&t.0.join("none"), Stat::None).is_err());
    }

    #[test]
    fn devices_and_pipes_are_not_read() {
        let t = Tmp::new();
        let (link, pipe) = (t.0.join("link"), t.0.join("pipe"));
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
        assert_eq!(unsafe { libc::mkfifo(CString::new(pipe.as_os_str().as_bytes()).unwrap().as_ptr(), 0o600) }, 0);
        assert!([link, pipe, t.0.clone()].iter().all(|p| Whole::open(p).is_err()));
    }

    #[test]
    fn known_only_while_unchanged() {
        let t = Tmp::new();
        let p = t.0.join("f");
        fs::write(&p, b"hello").unwrap();
        let k = Known { crc: 7, sums: Some(crate::hash::sums(b"hello")) };
        let f = File::open(&p).unwrap();
        remember(&f, &f.metadata().unwrap(), &k);
        let look = || recall(&p, &tree(&t.0, Stat::Files).unwrap()[0]);
        if look().is_none() {
            return; // no extended attributes on this file system
        }
        assert_eq!(look(), Some(k));
        // same size, another time
        let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
        (&f).write_all(b"HELLO").unwrap();
        f.set_modified(std::time::UNIX_EPOCH).unwrap();
        assert_eq!(look(), None);
        remember(&f, &f.metadata().unwrap(), &Known { crc: 9, sums: None });
        assert_eq!(look(), Some(Known { crc: 9, sums: None }));
        forget(&f);
        assert_eq!(look(), None);
    }
}
