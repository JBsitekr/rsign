//! Checking results. verify: everything a signed app states about itself matches what is on disk.
//! ipa_matches: an IPA holds exactly an app folder. compare: two signed copies of one app (by
//! zsign and rsign, say) differ only where the time of signing shows.

use crate::{
    bundle,
    files::{self, by_path, Item, Kind, Stat, Whole},
    hash::{self, Sums},
    macho, plists,
    sign::Res,
    zip::{self, Unpacker},
};
use foreign_types::ForeignType;
use openssl::{
    cms::{CMSOptions, CmsContentInfo},
    stack::Stack,
    x509::X509,
};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io,
    os::{raw::c_void, unix::ffi::OsStrExt},
    path::Path,
    sync::OnceLock,
};

const CMS: u32 = 0x10000;

extern "C" {
    fn CMS_get1_certs(cms: *mut c_void) -> *mut c_void; // not in openssl-sys
}

fn be(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?) as usize)
}

/// Blobs of an embedded signature by slot.
fn blobs(signature: &[u8]) -> Option<BTreeMap<u32, &[u8]>> {
    if be(signature, 0)? != 0xfade0cc0 {
        return None;
    }
    let mut found = BTreeMap::new();
    for i in 0..be(signature, 8)?.min(64) {
        let b = signature.get(be(signature, 16 + 8 * i)?..)?;
        found.insert(be(signature, 12 + 8 * i)? as u32, b.get(..be(b, 4)?)?);
    }
    Some(found)
}

/// The entitlements an executable is signed with (its first slice).
pub fn entitlements(exe: &Path) -> Option<Dictionary> {
    let file = Whole::open(exe).ok()?;
    let (_, signature) = macho::slices(&file).ok()?[0].signed_parts(&file)?;
    plists::read(blobs(signature)?.get(&5)?.get(8..)?).ok()?.into_dictionary()
}

fn is_directory(slot: u32) -> bool {
    slot == 0 || (0x1000..0x1005).contains(&slot)
}

/// A signed app folder. The app is untrusted: only paths that were found on disk are opened.
struct App<'a> {
    root: &'a Path,
    items: Vec<Item>,
    sums: Vec<OnceLock<Sums>>,
}

impl App<'_> {
    fn find(&self, rel: &str) -> Option<usize> {
        self.items.binary_search_by(|i| by_path(&i.rel, rel.as_bytes())).ok()
    }

    fn open(&self, i: usize) -> Res<Whole> {
        Whole::open(&self.items[i].path(self.root)).map_err(|e| e.to_string())
    }

    fn sums(&self, i: usize) -> Res<Sums> {
        if let Some(s) = self.sums[i].get() {
            return Ok(*s);
        }
        let s = hash::sums(&self.open(i)?);
        Ok(*self.sums[i].get_or_init(|| s))
    }

    fn plist(&self, rel: &str) -> Option<Dictionary> {
        plists::read(&self.open(self.find(rel)?).ok()?).ok()?.into_dictionary()
    }
}

/// A folder with a signature: "" or "path/", and its executable.
struct Bundle {
    prefix: String,
    exe: String,
}

/// Checks every signature in `app`: code pages, special slots and CMS signature of each Mach-O
/// file, and that each bundle's CodeResources lists exactly the files that are there.
/// `app` can be a single Mach-O file too. Ok(summary) or Err(problems).
pub fn verify(app: &Path) -> Res<String> {
    if app.is_file() {
        // one in a bundle may be signed with the Info.plist next to it
        let loose = !app.with_file_name("Info.plist").exists();
        let pages = signature(&Whole::open(app).map_err(|e| e.to_string())?, None, loose)?;
        return Ok(format!("{pages} pages: all right{}", if loose { "" } else { " (the files around it are only checked with their folder)" }));
    }
    let items = files::tree(app, Stat::Files)?;
    let sums = items.iter().map(|_| OnceLock::new()).collect();
    let app = App { root: app, items, sums };
    let mut bundles = Vec::new();
    for i in &app.items {
        let Some(prefix) = std::str::from_utf8(&i.rel).ok().and_then(|r| r.strip_suffix("Info.plist")) else { continue };
        if (prefix.is_empty() || prefix.ends_with('/')) && app.find(&format!("{prefix}_CodeSignature/CodeResources")).is_some() {
            if let Some(exe) = app.plist(&format!("{prefix}Info.plist")).and_then(|d| Some(d.get("CFBundleExecutable")?.as_string()?.to_string())) {
                bundles.push(Bundle { prefix: prefix.into(), exe });
            }
        }
    }
    if !bundles.iter().any(|b| b.prefix.is_empty()) {
        return Err("no signed app: Info.plist or CodeResources is missing or damaged".into());
    }
    let main: HashMap<String, &Bundle> = bundles.iter().map(|b| (format!("{}{}", b.prefix, b.exe), b)).collect();

    let resources: Vec<Res<usize>> = bundles.par_iter().map(|b| resources(&app, b).map_err(|e| format!("{}{e}", b.prefix))).collect();
    let machos: Vec<Option<Res<usize>>> = (0..app.items.len())
        .into_par_iter()
        .map(|i| {
            let rel = String::from_utf8_lossy(&app.items[i].rel);
            if app.items[i].kind != Kind::File || !(main.contains_key(&*rel) || bundle::signable(&rel)) {
                return None;
            }
            let r = match app.open(i) {
                Ok(f) if f.is_macho() => signature(&f, main.get(&*rel).map(|b| (&app, *b)), true),
                Ok(_) => return None,
                Err(e) => Err(e),
            };
            Some(r.map_err(|e| format!("{rel}: {e}")))
        })
        .collect();

    let machos: Vec<_> = machos.into_iter().flatten().collect();
    let problems: Vec<&str> = resources.iter().chain(&machos).filter_map(|r| r.as_ref().err()).map(|e| e.as_str()).take(20).collect();
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    let total = |v: &[Res<usize>]| v.iter().flatten().sum::<usize>();
    Ok(format!("{} bundles with {} resources, {} Mach-O files with {} pages: all right", bundles.len(), total(&resources), machos.len(), total(&machos)))
}

/// Every file of a bundle is sealed, with the right hashes, and nothing else is. Returns the number of seals.
fn resources(app: &App, b: &Bundle) -> Res<usize> {
    let exe = app.find(&format!("{}{}", b.prefix, b.exe)).filter(|i| app.items[*i].kind == Kind::File).ok_or_else(|| format!("{}: missing", b.exe))?;
    if !app.open(exe).map_err(|e| format!("{}: {e}", b.exe))?.is_macho() {
        return Err(format!("{}: not a Mach-O executable", b.exe)); // the others are checked with the rest of the code
    }
    let rel = format!("{}_CodeSignature/CodeResources", b.prefix);
    let seals = app.plist(&rel).ok_or("CodeResources: can't be read")?;
    let section = |k: &str| seals.get(k).and_then(|v| v.as_dictionary());
    let (old, new) = (section("files").ok_or("CodeResources: no files")?, section("files2").ok_or("CodeResources: no files2")?);
    let all: Vec<_> = old.into_iter().map(|e| (e, true)).chain(new.into_iter().map(|e| (e, false))).collect();
    all.par_iter().try_for_each(|&((k, seal), is_old)| {
        let bad = |what: &str| Err(format!("{k}: {what}"));
        let text = |f: &str| seal.as_dictionary()?.get(f)?.as_string();
        let data = |f: &str| seal.as_dictionary()?.get(f)?.as_data();
        let Some(i) = app.find(&format!("{}{k}", b.prefix)) else {
            let optional = seal.as_dictionary().and_then(|d| d.get("optional")?.as_boolean()) == Some(true);
            return if optional { Ok(()) } else { bad("missing") };
        };
        match app.items[i].kind {
            Kind::Dir => bad("is a folder"),
            Kind::Link => {
                let to = fs::read_link(app.items[i].path(app.root)).map_err(|e| format!("{k}: {e}"))?;
                if text("symlink").map(Path::new) == Some(&to) { Ok(()) } else { bad("link not sealed as it is") }
            }
            Kind::File => {
                let (sha1, sha256) = app.sums(i).map_err(|e| format!("{k}: {e}"))?;
                // Xcode leaves this one out of the new list
                if data("hash").or(seal.as_data()).map_or(is_old, |h| h != sha1) {
                    return bad("SHA-1 wrong");
                }
                if !is_old && data("hash2") != Some(&sha256) { bad("SHA-256 wrong") } else { Ok(()) }
            }
        }
    })?;
    for i in app.items.iter().filter(|i| i.kind != Kind::Dir) {
        let Some(k) = i.rel.strip_prefix(b.prefix.as_bytes()).filter(|k| !k.starts_with(b"_CodeSignature/") && *k != b.exe.as_bytes()) else { continue };
        // the App Store adds the first after signing; the rules leave the second out of both lists, and
        // the others out of the new one; links are only in the new one
        let left_out = k.starts_with(b"SC_Info/") || k.ends_with(b".lproj/locversion.plist") || (i.kind == Kind::Link && (k.ends_with(b".DS_Store") || k == b"PkgInfo"));
        if !left_out && !std::str::from_utf8(k).is_ok_and(|k| new.contains_key(k) || old.contains_key(k)) {
            return Err(format!("{}: not sealed in CodeResources", String::from_utf8_lossy(k)));
        }
    }
    Ok(new.len())
}

/// Checks the signature of every slice; returns the number of code pages checked. `loose`: without a
/// bundle, an Info.plist in the file itself counts.
fn signature(file: &[u8], bundle: Option<(&App, &Bundle)>, loose: bool) -> Res<usize> {
    let mut pages = 0;
    for s in macho::slices(file)? {
        let (code, signature) = s.signed_parts(file).ok_or("not signed")?;
        if !s.linkedit_fits(file) {
            return Err("signature outside __LINKEDIT".into());
        }
        let blobs = blobs(signature).ok_or("damaged signature")?;
        let dirs: Vec<&[u8]> = blobs.iter().filter(|b| is_directory(*b.0)).map(|b| *b.1).collect();
        for d in &dirs {
            pages += directory(d, code, &blobs, bundle, if loose { s.info_plist(file) } else { &[] })?;
        }
        // the CMS signature covers the first CodeDirectory, and names the hashes of all of them
        let first = blobs.get(&0).ok_or("no CodeDirectory")?;
        let cms = blobs.get(&CMS).and_then(|b| b.get(8..)).filter(|b| !b.is_empty()).ok_or("signed without a certificate (ad hoc)")?;
        let good = CmsContentInfo::from_der(cms).and_then(|mut c| c.verify(None, None, Some(first), None, CMSOptions::NO_SIGNER_CERT_VERIFY | CMSOptions::BINARY));
        if good.is_err() {
            return Err("CMS signature wrong".into());
        }
        if !names(cms, &dirs) {
            return Err("CMS signature names other CodeDirectories".into());
        }
    }
    Ok(pages)
}

/// Two attributes of a CMS signature name the hashes of the CodeDirectories: a plist the first 20
/// bytes of each, and another one all of them. They can be left out, but not be wrong.
fn names(cms: &[u8], dirs: &[&[u8]]) -> bool {
    let find = |n: &[u8]| cms.windows(n.len()).position(|w| w == n);
    let hashes: Vec<Vec<u8>> = dirs.iter().map(|d| if d.get(37) == Some(&1) { hash::sha1(d).into() } else { hash::sha256(d).into() }).collect();
    let listed = || {
        let plist = cms.get(find(b"<?xml")?..find(b"</plist>")? + 8)?;
        plists::read(plist).ok()?.into_dictionary()?.remove("cdhashes")?.into_array()
    };
    let start = |h: &Vec<u8>| Value::Data(h[..20].to_vec());
    let second = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x02]; // 1.2.840.113635.100.9.2
    listed().is_none_or(|l| l.iter().eq(hashes.iter().map(start).collect::<Vec<_>>().iter())) && (find(&second).is_none() || hashes.iter().all(|h| h.len() == 20 || find(h).is_some()))
}

/// `plist`: the one that counts if there is no bundle, or nothing if that isn't known.
fn directory(d: &[u8], code: &[u8], blobs: &BTreeMap<u32, &[u8]>, bundle: Option<(&App, &Bundle)>, plist: &[u8]) -> Res<usize> {
    let short = "damaged CodeDirectory";
    let field = |at| be(d, at).ok_or(short);
    let (hashes, special, slots, limit) = (field(16)?, field(24)?, field(28)?, field(32)?);
    let &[size, kind, _, shift] = d.get(36..).and_then(|x| x.first_chunk()).ok_or(short)?;
    let size = size as usize;
    let hash = |b: &[u8]| match kind {
        1 => hash::sha1(b).to_vec(),
        _ => hash::sha256(b)[..size].to_vec(),
    };
    if !matches!((kind, size), (1, 20) | (2, 32) | (3, 20)) || !(12..=20).contains(&shift) {
        return Err("unknown kind of CodeDirectory".into());
    }
    if limit != code.len() || slots != code.len().div_ceil(1 << shift) {
        return Err("signature does not cover the whole code".into());
    }
    let start = special.checked_mul(size).and_then(|n| hashes.checked_sub(n)).ok_or(short)?;
    let all = d.get(start..hashes + slots * size).ok_or(short)?;
    let (special, pages) = all.split_at(hashes - start);
    if let Some(i) = code.par_chunks(1 << shift).zip(pages.par_chunks(size)).position_any(|(p, h)| hash(p) != h) {
        return Err(format!("page {i} hash wrong"));
    }
    // slot -1 is the last special one
    for (n, have) in special.rchunks(size).enumerate().map(|(i, h)| (i as u32 + 1, h)) {
        let of = |rel: &str| {
            let Some((app, b)) = bundle else { return Ok(None) };
            let sums = app.find(&format!("{}{rel}", b.prefix)).map(|i| app.sums(i)).transpose()?;
            Ok::<_, String>(sums.map(|s| if kind == 1 { s.0.to_vec() } else { s.1[..size].to_vec() }))
        };
        let want = match n {
            1 if bundle.is_none() => (!plist.is_empty()).then(|| hash(plist)),
            1 => of("Info.plist")?,
            3 => of("_CodeSignature/CodeResources")?,
            2 | 5 | 7 => Some(blobs.get(&n).map_or(vec![0; size], |b| hash(b))),
            _ => None,
        };
        if want.is_some_and(|w| w != have) {
            return Err(format!("special slot -{n} wrong"));
        }
    }
    Ok(slots)
}

/// The IPA holds exactly the app folder (`Payload/<name>.app/...`), byte for byte. Reads the
/// archive in place instead of unpacking it.
pub fn ipa_matches(ipa: &Path, app: &Path) -> Res<String> {
    let ipa = fs::File::open(ipa).and_then(|f| macho::map(&f)).map_err(|e| format!("can't open the IPA: {e}"))?;
    let entries = zip::entries(&ipa)?;
    let prefix = [b"Payload/", app.file_name().ok_or("not an app folder")?.as_bytes()].concat();
    let items = files::tree(app, Stat::Files)?;
    // zips may leave folder entries out (xtool's IPA does), so folders only count if they are empty
    let has_files = |i: usize| items.get(i + 1).is_some_and(|n| n.rel.starts_with(&items[i].rel) && n.rel[items[i].rel.len()] == b'/');
    let mut left: BTreeSet<&[u8]> = items.iter().enumerate().filter(|(i, x)| x.kind != Kind::Dir || !has_files(*i)).map(|(_, x)| &x.rel[..]).collect();
    let mut pairs = Vec::new();
    for e in &entries {
        if e.kind == Kind::Dir && (e.rel == b"Payload" || e.rel == prefix) {
            continue;
        }
        let rel = e.rel.strip_prefix(&prefix[..]).and_then(|r| r.strip_prefix(b"/")).ok_or_else(|| format!("outside the app: {}", e.name()))?;
        let i = items.binary_search_by(|i| by_path(&i.rel, rel)).map_err(|_| format!("only in the IPA: {}", e.name()))?;
        left.remove(rel);
        pairs.push((e, &items[i]));
    }
    if let Some(rel) = left.first() {
        return Err(format!("not in the IPA: {}", String::from_utf8_lossy(rel)));
    }
    pairs.par_iter().try_for_each_init(Unpacker::new, |u, (e, item)| {
        let path = item.path(app);
        let differ = |_| format!("content differs: {}", e.name());
        if e.kind != item.kind || (e.kind == Kind::File && e.size != item.size) {
            return Err(differ(()));
        }
        let (link, file);
        let mut have: &[u8] = match e.kind {
            Kind::Dir => return Ok(()),
            Kind::Link => {
                link = fs::read_link(&path).map_err(|_| differ(()))?;
                link.as_os_str().as_bytes()
            }
            Kind::File => {
                file = Whole::open(&path).map_err(|_| differ(()))?;
                &file
            }
        };
        u.run(e, &mut |piece| {
            have = have.strip_prefix(piece).ok_or(io::ErrorKind::InvalidData)?;
            Ok(())
        })
        .map_err(|_| differ(()))?;
        if have.is_empty() { Ok(()) } else { Err(differ(())) }
    })?;
    Ok(format!("{} entries, the same to the byte", pairs.len()))
}

/// The certificates in a CMS signature, one after the other.
fn certificates(cms: &[u8]) -> Option<Vec<u8>> {
    let cms = CmsContentInfo::from_der(cms).ok()?;
    let all = unsafe { CMS_get1_certs(cms.as_ptr().cast()) };
    let all = (!all.is_null()).then(|| unsafe { Stack::<X509>::from_ptr(all.cast()) })?;
    Some(all.iter().flat_map(|c| c.to_der().unwrap_or_default()).collect())
}

/// A Mach-O file without what the time of signing changes: the CMS signature but for its
/// certificates, and the hash of CodeResources (which lists the hashes of other signed files).
/// Signatures are taken out, and returned blob by blob.
#[allow(clippy::type_complexity)]
fn timeless(file: &[u8]) -> Option<(Vec<u8>, Vec<(u32, Vec<u8>)>)> {
    let (mut rest, mut kept) = (file.to_vec(), Vec::new());
    for s in macho::slices(file).ok()? {
        let Some((code, signature)) = s.signed_parts(file) else { continue };
        let blobs = blobs(signature)?;
        rest[s.off + code.len()..][..signature.len()].fill(0);
        for (slot, b) in blobs {
            let mut b = if slot == CMS { b.get(8..).and_then(certificates).unwrap_or_default() } else { b.to_vec() };
            if is_directory(slot) {
                let (hashes, size) = (be(&b, 16)?, *b.get(36)? as usize);
                b.get_mut(hashes.checked_sub(3 * size)?..hashes - 2 * size)?.fill(0);
            }
            kept.push((slot, b));
        }
    }
    Some((rest, kept))
}

/// Compares two signed copies of one app. Ok(summary) or Err(differences).
pub fn compare(a: &Path, b: &Path) -> Res<String> {
    let names = |app: &Path| -> Res<BTreeSet<String>> { Ok(files::tree(app, Stat::None)?.iter().filter(|i| i.kind != Kind::Dir).map(|i| String::from_utf8_lossy(&i.rel).into()).collect()) };
    let (in_a, in_b) = (names(a)?, names(b)?);
    let mut problems: Vec<String> = in_a.symmetric_difference(&in_b).map(|p| format!("{p}: only in one copy")).collect();
    let both: Vec<&String> = in_a.intersection(&in_b).collect();
    let is_list = |p: &str| p.ends_with("_CodeSignature/CodeResources");
    let differing: Vec<(&String, Res<()>)> = both
        .par_iter()
        .filter_map(|p| {
            let (pa, pb) = (a.join(p), b.join(p));
            if fs::read_link(&pa).ok() != fs::read_link(&pb).ok() {
                return Some((*p, Err("link differs".to_string())));
            }
            let (x, y) = match (Whole::open(&pa), Whole::open(&pb)) {
                (Ok(x), Ok(y)) if x[..] != y[..] => (x, y),
                _ => return None, // the same, or links to folders
            };
            let r = if is_list(p) || (x.is_macho() && timeless(&x).is_some() && timeless(&x) == timeless(&y)) { Ok(()) } else { Err(format!("content differs ({} and {} bytes)", x.len(), y.len())) };
            Some((*p, r))
        })
        .collect();
    // files that differ only by time; the lists of hashes may differ in their entries for those
    let timed: BTreeSet<&str> = differing.iter().filter(|d| d.1.is_ok()).map(|d| d.0.as_str()).collect();
    for (p, r) in &differing {
        match r {
            Err(e) => problems.push(format!("{p}: {e}")),
            Ok(()) if is_list(p) => {
                let bundle = p.trim_end_matches("_CodeSignature/CodeResources");
                let read = |app: &Path| Whole::open(&app.join(p)).ok().and_then(|d| plists::read(&d).ok()?.into_dictionary());
                let without = |app: &Path| {
                    let mut d = read(app)?;
                    for section in ["files", "files2"] {
                        if let Some(Value::Dictionary(files)) = d.get_mut(section) {
                            files.retain(|k, _| !timed.contains(format!("{bundle}{k}").as_str()));
                        }
                    }
                    Some(d)
                };
                if without(a).is_none() || without(a) != without(b) {
                    problems.push(format!("{p}: lists other hashes"));
                }
            }
            Ok(()) => {}
        }
    }
    if problems.is_empty() {
        Ok(format!("{} files the same, {} differ only by the time of signing", both.len() - timed.len(), timed.len()))
    } else {
        problems.truncate(20);
        Err(problems.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cms_must_name_the_right_directories() {
        let (old, new) = ([&[0; 37][..], &[1, 9]].concat(), [&[0; 37][..], &[2, 9]].concat());
        let (sha1, sha256) = (hash::sha1(&old), hash::sha256(&new));
        let cms = |starts: &[&[u8]], full: &[u8]| {
            let mut d = Dictionary::new();
            d.insert("cdhashes".into(), Value::Array(starts.iter().map(|h| Value::Data(h.to_vec())).collect()));
            [b"0\x82", &plists::write(&d.into())[..], &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x02], full].concat()
        };
        assert!(names(&cms(&[&sha256[..20]], &sha256), &[&new]));
        assert!(names(&cms(&[&sha1, &sha256[..20]], &sha256), &[&old, &new]));
        assert!(names(b"nothing", &[&new]));
        // one that isn't there, as zsign wrote for a signature with a single one until 2026
        assert!(!names(&cms(&[&sha1, &sha256[..20]], &sha256), &[&new]));
        assert!(!names(&cms(&[&sha256[..20]], &hash::sha256(b"")), &[&new]));
        assert!(!names(&cms(&[&sha1], &sha256), &[&old, &new]));
    }
}
