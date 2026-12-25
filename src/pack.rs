//! Writing the IPA of an app folder.
//! Stored (for installs): laid out first, so it can be served without ever being written.
//! Deflated (for exports).

use crate::{
    deflate::{self, Kept, WINDOW},
    files::{self, Bytes, Item, Kind, Stat, Whole},
    hash::{crc32, crc32_all},
    macho,
    sign::Res,
    zip::{self, Progress},
};
use flate2::{Compress, Compression, FlushCompress, Status};
use rayon::prelude::*;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufWriter, Write},
    ops::Range,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MAX32: u64 = 0xffff_ffff;

struct Entry {
    name: Vec<u8>, // Payload/X.app/...
    path: PathBuf,
    item: Item,
    link: Vec<u8>,
    size: u64,
    dos: [u8; 4],
    crc: u32,
    deflated: bool,
    packed: u64, // size in the archive
    at: u64,     // where its local header is
    zip64: bool,
}

fn dos_time(t: i64) -> [u8; 4] {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&(t as libc::time_t), &mut tm) };
    let year = tm.tm_year + 1900;
    let (time, date) = if year < 1980 {
        (0, (1 << 5) | 1)
    } else {
        ((tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec / 2), ((year.min(2107) - 1980) << 9) | ((tm.tm_mon + 1) << 5) | tm.tm_mday)
    };
    let (t, d) = ((time as u16).to_le_bytes(), (date as u16).to_le_bytes());
    [t[0], t[1], d[0], d[1]]
}

/// Payload/, Payload/<App>.app/ and everything inside, in a fixed order.
fn list(app: &Path) -> Res<Vec<Entry>> {
    let bad = |e: io::Error| format!("{}: {e}", app.display());
    let meta = fs::metadata(app).map_err(bad)?;
    let folder = app.file_name().filter(|_| meta.is_dir()).ok_or_else(|| format!("{}: not an app folder", app.display()))?;
    let mut last = (meta.mtime(), dos_time(meta.mtime())); // most files are from the same second
    let dir = |name: &[u8], mode: u32| Entry {
        name: name.to_vec(),
        path: PathBuf::new(),
        item: Item { rel: Vec::new(), kind: Kind::Dir, mode, size: 0, mtime: 0, mtime_nsec: 0 },
        link: Vec::new(),
        size: 0,
        dos: last.1,
        crc: 0,
        deflated: false,
        packed: 0,
        at: 0,
        zip64: false,
    };
    let base = [b"Payload/", folder.as_bytes(), b"/"].concat();
    let mut out = vec![dir(b"Payload/", libc::S_IFDIR as u32 | 0o755), dir(&base, meta.mode())];
    for item in files::tree(app, Stat::All)? {
        let mut name = [&base, &item.rel[..]].concat();
        let path = item.path(app);
        let (mut link, mut size) = (Vec::new(), 0);
        match item.kind {
            Kind::Dir => name.push(b'/'),
            Kind::Link => {
                link = fs::read_link(&path).map_err(|e| format!("{}: {e}", path.display()))?.into_os_string().into_vec();
                size = link.len() as u64;
            }
            Kind::File => size = item.size,
        }
        if last.0 != item.mtime {
            last = (item.mtime, dos_time(item.mtime));
        }
        out.push(Entry { crc: crc32(0, &link), name, path, item, link, size, dos: last.1, deflated: false, packed: size, at: 0, zip64: false });
    }
    Ok(out)
}

impl Entry {
    /// The file's bytes, as long as it still has the size it was listed with.
    fn open(&self) -> Res<Whole> {
        let f = Whole::open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        if f.len() as u64 != self.size { Err(format!("{}: changed while archiving", self.path.display())) } else { Ok(f) }
    }

    fn known_crc(&self) -> Option<u32> {
        files::recall(&self.path, &self.item).map(|k| k.crc)
    }

    fn has_data(&self) -> bool {
        self.item.kind == Kind::File && self.size > 0
    }

    /// The first 30 bytes of the local header (`skip` 0), or the same fields of a directory record.
    fn fields(&self, zip64: bool) -> Vec<u8> {
        let needs: u16 = if zip64 { 45 } else if self.deflated || self.item.kind == Kind::Dir { 20 } else { 10 };
        let mut b = Vec::with_capacity(64 + self.name.len());
        for v in [needs, 0x0800, if self.deflated { 8 } else { 0 }] {
            b.extend_from_slice(&v.to_le_bytes()); // 0x0800: names are UTF-8
        }
        b.extend_from_slice(&self.dos);
        b.extend_from_slice(&self.crc.to_le_bytes());
        for v in [self.packed, self.size] {
            b.extend_from_slice(&(if self.zip64 { MAX32 } else { v } as u32).to_le_bytes());
        }
        b.extend_from_slice(&(self.name.len() as u16).to_le_bytes());
        b
    }

    fn local_header(&self) -> Vec<u8> {
        let mut b = b"PK\x03\x04".to_vec();
        b.extend(self.fields(self.zip64));
        b.extend_from_slice(&(if self.zip64 { 20u16 } else { 0 }).to_le_bytes());
        b.extend_from_slice(&self.name);
        if self.zip64 {
            b.extend_from_slice(&[1, 0, 16, 0]);
            b.extend_from_slice(&self.size.to_le_bytes());
            b.extend_from_slice(&self.packed.to_le_bytes());
        }
        b
    }
}

/// The central directory and the end records, for an archive whose entries end at `start`.
fn directory(entries: &[Entry], start: u64) -> Vec<u8> {
    let mut b = Vec::new();
    for e in entries {
        let far = e.at >= MAX32;
        let extra = if e.zip64 { 16u16 } else { 0 } + if far { 8 } else { 0 };
        b.extend_from_slice(b"PK\x01\x02\x2d\x03"); // made by: version 4.5, Unix
        b.extend(e.fields(extra > 0));
        b.extend_from_slice(&(if extra > 0 { extra + 4 } else { 0 }).to_le_bytes());
        b.extend_from_slice(&[0; 6]); // comment, disk, internal attributes
        b.extend_from_slice(&((e.item.mode & 0xffff) << 16 | if e.item.kind == Kind::Dir { 0x10 } else { 0 }).to_le_bytes());
        b.extend_from_slice(&(e.at.min(MAX32) as u32).to_le_bytes());
        b.extend_from_slice(&e.name);
        if extra > 0 {
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(&extra.to_le_bytes());
            if e.zip64 {
                b.extend_from_slice(&e.size.to_le_bytes());
                b.extend_from_slice(&e.packed.to_le_bytes());
            }
            if far {
                b.extend_from_slice(&e.at.to_le_bytes());
            }
        }
    }
    let (count, size) = (entries.len() as u64, b.len() as u64);
    if count >= 0xffff || start >= MAX32 || size >= MAX32 {
        b.extend_from_slice(b"PK\x06\x06");
        b.extend_from_slice(&44u64.to_le_bytes());
        b.extend_from_slice(&[45, 3, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for v in [count, count, size, start] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(b"PK\x06\x07\0\0\0\0");
        b.extend_from_slice(&(start + size).to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
    }
    b.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    for _ in 0..2 {
        b.extend_from_slice(&(count.min(0xffff) as u16).to_le_bytes());
    }
    for v in [size, start] {
        b.extend_from_slice(&(v.min(MAX32) as u32).to_le_bytes());
    }
    b.extend_from_slice(&[0, 0]);
    b
}

// MARK: Stored

enum Piece {
    Bytes(Vec<u8>),
    File(PathBuf),
}

struct Part {
    start: u64,
    len: u64,
    piece: Piece,
}

/// The stored IPA of an app folder, read on demand.
pub struct Stream {
    parts: Vec<Part>,
    pub size: u64,
    /// Bytes read now to work out CRCs (the rest were known)
    pub crc_bytes: u64,
}

/// Times of the last plan or stored write, or why it failed; for the app's log.
pub static LAST_TIMING: Mutex<String> = Mutex::new(String::new());

fn note(s: String) {
    if let Ok(mut t) = LAST_TIMING.lock() {
        *t = s;
    }
}

impl Stream {
    /// Lays out the whole archive.
    pub fn plan(app: &Path) -> Res<Stream> {
        let r = Stream::lay_out(app);
        match &r {
            Ok((_, times)) => note(times.clone()),
            Err(e) => note(e.clone()),
        }
        r.map(|r| r.0)
    }

    fn lay_out(app: &Path) -> Res<(Stream, String)> {
        let start = Instant::now();
        let mut entries = list(app)?;
        let listed = start.elapsed().as_secs_f64();
        // what is newer could still change without getting another time (see files::next_tick)
        let settled = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |t| t.as_secs() as i64 - 2);
        let read = entries
            .par_iter_mut()
            .with_max_len(16)
            .filter(|e| e.has_data())
            .map(|e| {
                if let Some(crc) = e.known_crc() {
                    e.crc = crc;
                    return Ok(0);
                }
                let f = e.open()?;
                e.crc = crc32_all(&f);
                if e.item.mtime < settled {
                    f.remember(e.crc, None);
                }
                Ok(e.size)
            })
            .collect::<Res<Vec<u64>>>()?;
        let crc_bytes = read.iter().sum();

        let mut s = Stream { parts: Vec::new(), size: 0, crc_bytes };
        for e in &mut entries {
            e.at = s.size;
            e.zip64 = e.size >= MAX32;
            s.bytes(&e.local_header());
            if e.has_data() {
                s.parts.push(Part { start: s.size, len: e.size, piece: Piece::File(std::mem::take(&mut e.path)) });
                s.size += e.size;
            } else {
                s.bytes(&e.link);
            }
        }
        s.bytes(&directory(&entries, s.size));
        let times = format!(
            "list {listed:.2} ({} entries), CRC {:.2} ({:.0} MB read, {} kept)",
            entries.len(),
            start.elapsed().as_secs_f64() - listed,
            crc_bytes as f64 / 1048576.0,
            read.iter().filter(|&&n| n == 0).count()
        );
        Ok((s, times))
    }

    fn bytes(&mut self, b: &[u8]) {
        match self.parts.last_mut() {
            Some(Part { len, piece: Piece::Bytes(have), .. }) => {
                have.extend_from_slice(b);
                *len += b.len() as u64;
            }
            _ => self.parts.push(Part { start: self.size, len: b.len() as u64, piece: Piece::Bytes(b.to_vec()) }),
        }
        self.size += b.len() as u64;
    }

    /// Copies the bytes at `off` into `buf`. Returns how many (0 at the end). An error if a file
    /// can't be read or became shorter since the plan. Several threads may read at once.
    pub fn read(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        let first = self.parts.partition_point(|p| p.start + p.len <= off);
        let mut done = 0;
        for p in &self.parts[first..] {
            if done == buf.len() {
                break;
            }
            let at = off + done as u64 - p.start;
            let n = (p.len - at).min((buf.len() - done) as u64) as usize;
            let to = &mut buf[done..done + n];
            match &p.piece {
                Piece::Bytes(b) => to.copy_from_slice(&b[at as usize..][..n]),
                Piece::File(path) => File::open(path)?.read_exact_at(to, at)?,
            }
            done += n;
        }
        Ok(done)
    }
}

/// Reports at most once per percent, but not at the end: that is when everything is done.
struct Report<'a> {
    progress: Progress<'a>,
    total: u64,
    done: u64,
    last: f64,
}

impl Report<'_> {
    fn add(&mut self, n: u64) {
        self.done += n;
        let part = self.done as f64 / self.total.max(1) as f64;
        if let Some(report) = self.progress.filter(|_| part < 1.0 && part - self.last >= 0.01) {
            self.last = part;
            report(part);
        }
    }
}

/// The archive under a temporary name until it is complete.
struct Out<'a> {
    file: BufWriter<File>,
    part: PathBuf,
    to: &'a Path,
    /// It replaces the IPA that the app came from
    over: bool,
    pos: u64,
}

/// The name of an archive while it is being written.
pub fn part(to: &Path) -> PathBuf {
    let mut part = to.as_os_str().to_owned();
    part.push(".part");
    part.into()
}

impl Out<'_> {
    fn new<'a>(to: &'a Path, from: Option<&Path>) -> io::Result<Out<'a>> {
        if fs::metadata(to).is_ok_and(|m| !m.is_file()) {
            return Err(io::Error::other("not a regular file")); // but a folder, or /dev/null
        }
        let part = part(to);
        let _ = fs::remove_file(&part);
        let file = BufWriter::with_capacity(1 << 20, File::create_new(&part)?);
        let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        Ok(Out { file, part, to, over: from.is_some_and(|from| id(from) == id(to)), pos: 0 })
    }

    fn put(&mut self, b: &[u8]) -> io::Result<()> {
        self.pos += b.len() as u64;
        self.file.write_all(b)
    }

    fn finish(mut self) -> io::Result<()> {
        self.file.flush()?;
        // A rename that replaces a file waits, on ext4, until all of the new one is on the disk. That
        // takes much longer than all the rest, but the old file may be the only copy of the app.
        if !self.over {
            let _ = fs::remove_file(self.to);
        }
        fs::rename(&self.part, self.to)?;
        self.part = PathBuf::new();
        Ok(())
    }
}

impl Drop for Out<'_> {
    fn drop(&mut self) {
        if !self.part.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.part);
        }
    }
}

/// Writes the IPA of `app` to `to`. `level` 0: stored, 1 to 9: deflated. `from`: the IPA that the
/// app was unpacked from. At level 1, what didn't change since is copied from it.
pub fn write(app: &Path, to: &Path, level: u32, from: Option<&Path>, progress: Progress) -> Res<()> {
    let r = Out::new(to, from).map_err(|e| format!("{}: {e}", to.display())).and_then(|out| match level {
        0 => write_stored(app, out, progress),
        _ => write_deflated(app, out, level.min(9), from.filter(|_| level == 1), progress),
    });
    match &r {
        Ok(()) => progress.iter().for_each(|p| p(1.0)),
        Err(e) => note(e.clone()),
    }
    r
}

fn write_stored(app: &Path, mut out: Out, progress: Progress) -> Res<()> {
    let start = Instant::now();
    let (s, times) = Stream::lay_out(app)?;
    let laid = start.elapsed().as_secs_f64();
    let to = out.to;
    let bad = |e: io::Error| format!("{}: {e}", to.display());
    let mut report = Report { progress, total: s.size, done: 0, last: 0.0 };
    for p in &s.parts {
        match &p.piece {
            Piece::Bytes(b) => out.put(b).map_err(bad)?,
            Piece::File(path) => {
                let f = Whole::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
                if f.len() as u64 != p.len {
                    return Err(format!("{}: changed while archiving", path.display()));
                }
                for piece in f.chunks(8 << 20) {
                    out.put(piece).map_err(bad)?;
                    report.add(piece.len() as u64);
                }
            }
        }
    }
    out.finish().map_err(bad)?;
    note(format!("{times}, write {:.2} ({:.0} MB)", start.elapsed().as_secs_f64() - laid, s.size as f64 / 1048576.0));
    Ok(())
}

// MARK: Deflated

/// Files are deflated in pieces of this size, each on its own core.
const PIECE: usize = 1 << 20;
/// Input that is deflated in memory before it is written.
const BATCH: usize = 64 << 20;

struct Deflater<'a> {
    level: Compression,
    /// Compressors are used again: each has 270 KB of tables
    spare: Mutex<Vec<Compress>>,
    /// Deflated files of the IPA that the app was unpacked from
    old: HashMap<Vec<u8>, zip::Entry<'a>>,
}

impl<'a> Deflater<'a> {
    /// The bytes for the archive of a file that is still as it was unpacked: those of the old IPA,
    /// or the file itself if deflating it was no help. Fills in the entry; of any other file, the CRC.
    fn unchanged(&self, e: &mut Entry) -> Res<Option<Bytes<'a>>> {
        e.crc = e.known_crc().map_or_else(|| e.open().map(|f| crc32_all(&f)), Ok)?;
        let Some(old) = self.old.get(&e.name).filter(|old| (old.size, old.crc) == (e.size, e.crc)) else {
            return Ok(None);
        };
        e.deflated = (old.data.len() as u64) < old.size;
        let data = if e.deflated { Bytes::Lent(old.data) } else { e.open()?.bytes };
        e.packed = data.len() as u64;
        Ok(Some(data))
    }

    /// The code of an executable that was signed: it is still in the old IPA.
    fn kept(&self, e: &Entry, file: &[u8]) -> Option<Kept<'a>> {
        let old = self.old.get(&e.name)?;
        deflate::kept(old.data, old.size as usize, old.crc, file, e.crc, macho::code_end(file)?)
    }

    /// Deflates a piece of a file. Pieces put one after the other make one stream: each may refer
    /// to the bytes before it, and all but the last end on a byte boundary.
    fn piece(&self, file: &[u8], part: Range<usize>) -> Res<Vec<u8>> {
        let mut c = self.spare.lock().unwrap().pop().unwrap_or_else(|| Compress::new(self.level, false));
        let (at, piece) = (part.start, &file[part.clone()]);
        let flush = if part.end == file.len() { FlushCompress::Finish } else { FlushCompress::Sync };
        let mut out = Vec::with_capacity(piece.len() + piece.len() / 1000 + 64);
        (|| {
            c.reset();
            if at > 0 {
                c.set_dictionary(&file[at.saturating_sub(WINDOW)..at])?;
            }
            // finished when there is room left over
            while c.compress_vec(&piece[c.total_in() as usize..], &mut out, flush)? != Status::StreamEnd && out.len() == out.capacity() {
                out.reserve(4096);
            }
            Ok(())
        })()
        .map_err(|e: flate2::CompressError| format!("deflate: {e}"))?;
        self.spare.lock().unwrap().push(c);
        Ok(out)
    }

    fn pieces(&self, file: &[u8], part: Range<usize>) -> Res<Vec<Bytes<'a>>> {
        let piece = |i: usize| self.piece(file, part.start + i * PIECE..part.end.min(part.start + (i + 1) * PIECE)).map(Bytes::Own);
        (0..part.len().div_ceil(PIECE)).into_par_iter().with_max_len(1).map(piece).collect()
    }

    /// Fills in the entry's CRC and size, and returns its bytes for the archive: deflated if that helps.
    fn pack(&self, e: &mut Entry) -> Res<Vec<Bytes<'a>>> {
        if !e.has_data() {
            return Ok(vec![Bytes::Own(std::mem::take(&mut e.link))]);
        }
        if let Some(data) = self.unchanged(e)? {
            return Ok(vec![data]);
        }
        let f = e.open()?;
        let pieces = match self.kept(e, &f) {
            Some(k) => self.pieces(&f, 0..k.at.start)?.into_iter().chain(k.blocks).chain(self.pieces(&f, k.at.end..f.len())?).collect(),
            None => self.pieces(&f, 0..f.len())?,
        };
        e.packed = pieces.iter().map(|p| p.len() as u64).sum();
        e.deflated = e.packed < e.size;
        if !e.deflated {
            e.packed = e.size;
            return Ok(vec![f.bytes]);
        }
        Ok(pieces)
    }

    /// A file too big to be held in memory: its header is written again once the packed size is known.
    fn pack_big(&self, e: &mut Entry, out: &mut Out, report: &mut Report) -> Res<()> {
        let bad = |x: io::Error| x.to_string();
        e.zip64 = e.size >= 0xf000_0000; // deflate can make a file a little longer
        if let Some(data) = self.unchanged(e)? {
            report.add(e.size);
            return out.put(&e.local_header()).and_then(|_| out.put(&data)).map_err(bad);
        }
        let f = e.open()?;
        e.deflated = true;
        let header = e.local_header();
        out.put(&header).map_err(bad)?;
        let mut deflate = |part: Range<usize>, out: &mut Out| {
            part.clone().step_by(BATCH).try_for_each(|at| {
                let part = at..part.end.min(at + BATCH);
                self.pieces(&f, part.clone())?.iter().try_for_each(|p| out.put(p)).map_err(bad)?;
                report.add(part.len() as u64);
                Ok::<_, String>(())
            })
        };
        if let Some(k) = self.kept(e, &f) {
            deflate(0..k.at.start, out)?;
            k.blocks.iter().try_for_each(|b| out.put(b)).map_err(bad)?;
            deflate(k.at.end..f.len(), out)?;
            report.add(k.at.len() as u64);
        } else {
            deflate(0..f.len(), out)?;
        }
        e.packed = out.pos - e.at - header.len() as u64;
        out.file.flush().and_then(|_| out.file.get_ref().write_all_at(&e.local_header(), e.at)).map_err(bad)
    }
}

fn write_deflated(app: &Path, mut out: Out, level: u32, from: Option<&Path>, progress: Progress) -> Res<()> {
    let to = out.to;
    let bad = |e: io::Error| format!("{}: {e}", to.display());
    let from = from.map(|p| File::open(p).and_then(|f| macho::map(&f)).map_err(|e| format!("{}: {e}", p.display()))).transpose()?;
    let old = from.iter().map(|m| zip::entries(m)).collect::<Res<Vec<_>>>()?.into_iter().flatten().filter(|e| e.deflated);
    // zlib-rs level 1 is a quick mode ~14% bigger than zlib's; its 2 matches zlib's 1 in size and is still faster
    let d = Deflater { level: Compression::new(level.max(2)), spare: Mutex::default(), old: old.map(|e| (e.rel.clone(), e)).collect() };
    let mut entries = list(app)?;
    let mut report = Report { progress, total: entries.iter().map(|e| e.size).sum(), done: 0, last: 0.0 };
    let mut rest = &mut entries[..];
    while !rest.is_empty() {
        // as many files as fit into a batch
        let (mut n, mut size) = (1, rest[0].size);
        while n < rest.len() && size + rest[n].size <= BATCH as u64 {
            size += rest[n].size;
            n += 1;
        }
        let (batch, later) = std::mem::take(&mut rest).split_at_mut(n);
        rest = later;
        if batch[0].size > BATCH as u64 {
            batch[0].at = out.pos;
            d.pack_big(&mut batch[0], &mut out, &mut report)?;
            continue;
        }
        let packed = batch.par_iter_mut().with_max_len(4).map(|e| d.pack(e)).collect::<Res<Vec<_>>>()?;
        for (e, pieces) in batch.iter_mut().zip(packed) {
            e.at = out.pos;
            out.put(&e.local_header()).map_err(bad)?;
            pieces.iter().try_for_each(|p| out.put(p)).map_err(bad)?;
            report.add(e.size);
        }
    }
    let end = directory(&entries, out.pos);
    out.put(&end).map_err(bad)?;
    out.finish().map_err(bad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::Tmp;

    /// Every kind of entry, deflated in one piece, in several, and stored, unpacks to the same folder.
    #[test]
    fn round_trip() {
        let t = Tmp::new();
        let app = t.0.join("한글 & <A>.app");
        fs::create_dir_all(app.join("empty folder")).unwrap();
        let noise: Vec<u8> = (0..5_000_000u64).map(|i| (i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8).collect();
        let text: Vec<u8> = b"compress me ".iter().copied().cycle().take(3_500_000).collect();
        for (name, data) in [("noise", &noise[..]), ("text", &text), ("exactly a piece", &text[..PIECE]), ("one more", &text[..PIECE + 1]), ("empty", b""), ("small", b"x"), ("back\\slash", b"y")] {
            fs::write(app.join(name), data).unwrap();
        }
        std::os::unix::fs::symlink("small", app.join("link")).unwrap();
        for level in [0, 1, 6, 9] {
            let ipa = t.0.join(format!("{level}.ipa"));
            write(&app, &ipa, level, None, None).unwrap();
            crate::verify::ipa_matches(&ipa, &app).unwrap();
            let out = t.0.join(format!("out{level}"));
            crate::zip::extract(&ipa, &out, None).unwrap();
            crate::verify::ipa_matches(&ipa, &out.join("Payload").join(app.file_name().unwrap())).unwrap();
        }
        // the plan reads the same bytes as the file, in any pieces
        let s = Stream::plan(&app).unwrap();
        let whole = fs::read(t.0.join("0.ipa")).unwrap();
        assert_eq!(s.size, whole.len() as u64);
        let (mut off, mut buf) = (0, vec![0; 70_001]);
        while off < whole.len() {
            let n = s.read(off as u64, &mut buf).unwrap();
            assert_eq!(buf[..n], whole[off..off + n]);
            off += n;
        }
        assert_eq!(s.read(s.size, &mut buf).unwrap(), 0);
        assert_eq!(s.read(u64::MAX, &mut buf).unwrap(), 0);
        // an archive replaces a file, but nothing else
        fs::write(t.0.join("old.ipa"), "x").unwrap();
        write(&app, &t.0.join("old.ipa"), 0, None, None).unwrap();
        assert!(fs::read(t.0.join("old.ipa")).unwrap() == whole);
        assert!(write(&app, &app, 0, None, None).is_err() && !t.0.join("한글 & <A>.app.part").exists());
        // no half-written archive is left behind
        assert!(write(&t.0.join("none.app"), &t.0.join("x.ipa"), 1, None, None).is_err());
        assert!(!t.0.join("x.ipa").exists() && !t.0.join("x.ipa.part").exists());
    }

    /// Files are only copied from the old IPA if they didn't change.
    #[test]
    fn copies_what_did_not_change() {
        let t = Tmp::new();
        let app = t.0.join("A.app");
        fs::create_dir(&app).unwrap();
        let text = |n: usize| -> Vec<u8> { (0..n as u64).map(|i| b"some letters"[(i * i / 7 % 12) as usize]).collect() };
        for (name, size) in [("same", 90_000), ("same big", BATCH + 5), ("changed", 90_000), ("written again", 90_000), ("gone", 90_000)] {
            fs::write(app.join(name), text(size)).unwrap();
        }
        let (old, new) = (t.0.join("old.ipa"), t.0.join("new.ipa"));
        write(&app, &old, 9, None, None).unwrap();
        zip::extract(&old, &t.0, None).unwrap();
        let app = t.0.join("Payload/A.app");
        fs::remove_file(app.join("gone")).unwrap();
        for (name, byte) in [("changed", b'x'), ("written again", b's')] {
            // of the same size
            let f = fs::OpenOptions::new().write(true).open(app.join(name)).unwrap();
            f.write_all_at(&[byte], 0).unwrap();
            f.set_modified(std::time::UNIX_EPOCH).unwrap();
        }
        fs::write(app.join("new"), text(90_000)).unwrap();
        for (level, copied) in [(1, true), (2, false)] {
            write(&app, &new, level, Some(&old), None).unwrap();
            crate::verify::ipa_matches(&new, &app).unwrap();
            let maps = [&old, &new].map(|p| macho::map(&File::open(p).unwrap()).unwrap());
            let [old, new] = [0, 1].map(|i| zip::entries(&maps[i]).unwrap());
            let same = |name: &str| {
                let of = |all: &[zip::Entry]| all.iter().find(|e| e.name().ends_with(name)).map(|e| e.data.to_vec());
                of(&old) == of(&new)
            };
            assert_eq!(["/same", "/same big", "/written again", "/changed", "/new", "/gone"].map(same), [copied, copied, copied, false, false, false], "{level}");
        }
        // over the IPA that it is copied from
        write(&app, &old, 1, Some(&old), None).unwrap();
        crate::verify::ipa_matches(&old, &app).unwrap();
    }
}
