//! App folder signing: which bundles and loose Mach-O files to sign, in what order, and
//! CodeResources. Port of zsign bundle.cpp (its force-sign path, without a cache folder).
//!
//! The folder is listed once and every byte is hashed once. All files go through the cores
//! together, biggest first: resources are hashed (not even that, if their hashes were kept since
//! the IPA was unpacked), loose Mach-O files are signed, and executables of bundles are hashed.
//! Then the bundles are signed from the inside out, which is little work by now.

use crate::{
    files::{self, by_path, Item, Kind, Known, Stat, Whole},
    hash::{self, Sums},
    macho::{self, Draft},
    plists,
    sign::{Asset, Res},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use std::{
    cmp::Reverse,
    collections::HashSet,
    fs,
    io,
    ops::Range,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Mutex, OnceLock,
    },
    time::Instant,
};

/// A bundle to sign.
pub(crate) struct Node<'a> {
    rel: String, // "" for the app itself
    pub(crate) id: String,
    pub(crate) exe: String,
    /// SHA-256 of Info.plist
    info: [u8; 32],
    /// How many bundles are around it
    depth: usize,
    /// Where its files, its CodeResources and its executable are in Job::items
    range: Range<usize>,
    res_at: usize,
    exe_at: usize,
    draft: Mutex<Option<Draft<'a>>>,
}

impl Node<'_> {
    /// Path below the app of something in this bundle
    pub(crate) fn path(&self, name: &str) -> String {
        if self.rel.is_empty() { name.into() } else { format!("{}/{name}", self.rel) }
    }

    pub(crate) fn exe_is_macho(&self, app: &Path) -> bool {
        let exe = app.join(self.path(&self.exe));
        fs::symlink_metadata(&exe).is_ok_and(|m| m.is_file()) && macho::readable(&exe)
    }
}

/// How a finished file appears in CodeResources.
enum Sealed {
    File(Sums),
    Link(String),
}

/// One file to hash or sign.
enum Task<'a, 'b> {
    Exe(&'b Node<'a>),
    Other(usize),
}

struct Job<'a> {
    app: &'a Path,
    asset: &'a Asset,
    items: Vec<Item>,
    /// One per item, set when the item is final
    sealed: Vec<OnceLock<Sealed>>,
    /// What the caller should know about single files
    notes: Mutex<Vec<String>>,
    known: AtomicUsize,
    signed: AtomicUsize,
    grown: AtomicUsize,
}

/// None if the folder has no usable Info.plist: then it is no bundle to sign.
pub(crate) fn node<'a>(app: &Path, rel: &str) -> Option<Node<'a>> {
    let data = Whole::open(&app.join(rel).join("Info.plist")).ok()?;
    let plist = plists::read(&data).ok()?;
    let text = |k: &str| plist.as_dictionary()?.get(k)?.as_string().filter(|s| !s.is_empty() && !s.contains('\0')).map(str::to_string);
    let (id, exe) = (text("CFBundleIdentifier")?, text("CFBundleExecutable")?);
    // the app is untrusted: the executable must be inside its bundle
    if exe.contains(['/', '\\']) || exe == ".." || exe == "." {
        return None;
    }
    Some(Node { rel: rel.into(), id, exe, info: hash::sha256(&data), depth: 0, range: 0..0, res_at: 0, exe_at: 0, draft: Mutex::new(None) })
}

/// The app folder's own bundle, with an executable that can be signed. `cut`: see macho::has_room.
pub(crate) fn root<'a>(app: &Path, cut: bool) -> Res<Node<'a>> {
    let root = node(app, "").ok_or("Can't get BundleID or BundleExecutable in Info.plist")?;
    root.exe_is_macho(app).then_some(()).ok_or_else(|| format!("{}: not a Mach-O executable", root.exe))?;
    macho::has_room(&app.join(&root.exe), cut).then_some(()).ok_or_else(|| format!("{}: {}", root.exe, macho::NO_ROOM))?;
    Ok(root)
}

/// Is `rel` one of the app's own extensions? One in a watch app belongs to that.
pub(crate) fn is_extension(rel: &str) -> bool {
    rel.strip_prefix("PlugIns/").or(rel.strip_prefix("Extensions/")).is_some_and(|n| n.ends_with(".appex") && !n.contains('/'))
}

const ENCRYPTED: &str = "won't start, still encrypted by the App Store";

/// Signs the .app folder in place (zsign ZBundle::SignFolder with force). Returns a one-line
/// account of files and times for the app's log. `app` can be a single Mach-O file too.
///
/// Mistakes in the identity or the app's own Info.plist and executable are found before any file
/// is changed. A folder whose signing was cut off can be signed again.
pub fn sign_folder(app: &Path, asset: &Asset, remove_provision: bool) -> Res<String> {
    let start = Instant::now();
    asset.check()?;
    let doubts = asset.doubts().into_iter().map(|d| format!("iOS will refuse this: {d}"));
    if app.is_file() {
        let draft = macho::draft(app, asset, None, false)?;
        let encrypted = draft.encrypted().then(|| ENCRYPTED.to_string());
        draft.sign([0; 32])?;
        files::next_tick(app);
        return Ok(doubts.chain(encrypted).fold(format!("1 Mach-O file, {:.2} s", start.elapsed().as_secs_f64()), |s, d| s + "; " + &d));
    }
    let root = root(app, false)?;
    if !remove_provision {
        files::write_nofollow(&app.join("embedded.mobileprovision"), &asset.prov_data)?;
    }

    let mut items = files::tree(app, Stat::Files)?;
    let is_bundle = |rel: &[u8]| [".app", ".appex", ".framework", ".xctest"].iter().any(|s| rel.ends_with(s.as_bytes()));
    // what was left behind when signing was cut off; and profiles in extensions, which are from whoever
    // signed the app before: for other devices, or out of date
    let old = |i: &mut Item| {
        let (folder, name) = i.rel.iter().rposition(|&b| b == b'/').map_or((&[][..], &i.rel[..]), |at| (&i.rel[..at], &i.rel[at + 1..]));
        let profile = name == b"embedded.mobileprovision" && (is_bundle(folder) || (folder.is_empty() && remove_provision));
        i.kind != Kind::Dir && (profile || (i.kind == Kind::File && files::is_part(name)))
    };
    for i in items.extract_if(.., old) {
        files::remove(&i.path(app))?;
    }
    // a nested bundle without a usable executable (resources only) is sealed as it is (zsign fails)
    let found: Vec<Result<Node, String>> = items.par_iter().filter(|i| i.kind == Kind::Dir && is_bundle(&i.rel)).map(|i| {
        let rel = String::from_utf8_lossy(&i.rel);
        node(app, &rel).filter(|n| n.exe_is_macho(app)).ok_or_else(|| format!("not signed: {rel} (no Mach-O executable)"))
    }).collect();
    let mut notes: Vec<String> = doubts.collect();
    let mut nodes = vec![root]; // in tree order: outer bundles before inner ones
    for n in found {
        n.map_or_else(|note| notes.push(note), |n| nodes.push(n));
    }
    for n in nodes.iter().filter(|n| is_extension(&n.rel) && !n.id.strip_prefix(&nodes[0].id).is_some_and(|r| r.starts_with('.'))) {
        notes.push(format!("iOS will refuse this: the ID of {}, {}, doesn't start with the app's", n.rel, n.id));
    }

    // the list as it will be when signing is done: each bundle with a CodeResources file
    let ours: HashSet<Vec<u8>> = nodes.iter().map(|n| n.path("_CodeSignature/CodeResources").into_bytes()).collect();
    items.retain(|i| !ours.contains(&i.rel));
    items.extend(ours.into_iter().map(|rel| Item { rel, kind: Kind::File, mode: 0, size: 0, mtime: 0, mtime_nsec: 0 }));
    items.sort_by(|a, b| by_path(&a.rel, &b.rel)); // fast on a nearly sorted list

    let index = |rel: &str| items.binary_search_by(|i| by_path(&i.rel, rel.as_bytes())).map_err(|_| format!("{rel}: disappeared"));
    let mut around: Vec<usize> = Vec::new(); // where the bundles around this one end
    let mut special = HashSet::new();
    for n in &mut nodes {
        n.range = 0..items.len();
        if !n.rel.is_empty() {
            let at = index(&n.rel)? + 1;
            let inside = items[at..].iter().take_while(|i| i.rel.strip_prefix(n.rel.as_bytes()).is_some_and(|r| r.first() == Some(&b'/')));
            n.range = at..at + inside.count();
        }
        (n.res_at, n.exe_at) = (index(&n.path("_CodeSignature/CodeResources"))?, index(&n.path(&n.exe))?);
        special.extend([n.res_at, n.exe_at]);
        while around.pop_if(|end| *end <= n.range.start).is_some() {}
        n.depth = around.len();
        around.push(n.range.end);
    }
    let listed = start.elapsed().as_secs_f64();

    let sealed = items.iter().map(|_| OnceLock::new()).collect();
    let job = Job { app, asset, items, sealed, notes: Mutex::new(notes), known: 0.into(), signed: 0.into(), grown: 0.into() };
    let others = (0..job.items.len()).filter(|i| job.items[*i].kind != Kind::Dir && !special.contains(i));
    let mut tasks: Vec<(u64, Task)> = nodes.iter().map(|n| (job.items[n.exe_at].size, Task::Exe(n))).chain(others.map(|i| (job.items[i].size, Task::Other(i)))).collect();
    // biggest first, so that none is left for the end
    tasks.sort_by_key(|t| Reverse(t.0));
    tasks.into_iter().par_bridge().try_for_each(|(_, t)| match t {
        Task::Exe(n) => job.prepare(n),
        Task::Other(i) => job.settle(i),
    })?;
    let hashed = start.elapsed().as_secs_f64();
    for depth in (0..=nodes.iter().map(|n| n.depth).max().unwrap_or(0)).rev() {
        nodes.par_iter().filter(|n| n.depth == depth).try_for_each(|n| job.sign(n))?;
    }
    files::next_tick(app);

    let done = start.elapsed().as_secs_f64();
    let mut account = format!(
        "list {listed:.2} ({} files), hash {:.2} ({} known), sign {:.2} ({} bundles, {} Mach-O files, {} grown), CMS {:.2} CPU, total {done:.2} s",
        job.items.iter().filter(|i| i.kind != Kind::Dir).count(),
        hashed - listed,
        job.known.into_inner(),
        done - hashed,
        nodes.len(),
        job.signed.into_inner(),
        job.grown.into_inner(),
        asset.cms_nanos.swap(0, Relaxed) as f64 / 1e9,
    );
    for note in job.notes.into_inner().unwrap() {
        account += &format!("; {note}");
    }
    Ok(account)
}

/// Is a Mach-O file at `rel` one to sign? Debug symbols and the like are sealed as they are.
pub(crate) fn signable(rel: &str) -> bool {
    !rel.contains(".dSYM") && !rel.contains("_WatchKitStub")
}

impl<'a> Job<'a> {
    /// Hashes a bundle's executable.
    fn prepare(&self, n: &Node<'a>) -> Res<()> {
        let rel = n.path(&n.exe);
        let draft = macho::draft(&self.app.join(&rel), self.asset, Some((&n.id, n.info)), n.depth > 0)?;
        self.warn(&draft, &rel);
        *n.draft.lock().unwrap() = Some(draft);
        Ok(())
    }

    fn note(&self, note: String) {
        self.notes.lock().unwrap().push(note);
    }

    fn warn(&self, draft: &Draft, rel: &str) {
        if draft.encrypted() {
            self.note(format!("{ENCRYPTED}: {rel}"));
        }
    }

    /// Signs a bundle: everything in it is done.
    fn sign(&self, n: &Node<'a>) -> Res<()> {
        let res = self.code_resources(n)?;
        let dir = self.app.join(n.path("_CodeSignature"));
        if fs::symlink_metadata(&dir).is_ok_and(|m| m.is_symlink()) {
            return Err(format!("{}: is a link", dir.display()));
        }
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        files::write_nofollow(&dir.join("CodeResources"), &res)?;
        let resources = hash::sums(&res);
        let _ = self.sealed[n.res_at].set(Sealed::File(resources));

        let draft = n.draft.lock().unwrap().take().ok_or_else(|| format!("{}: not hashed", n.exe))?;
        if let Some(sums) = self.finish(draft, resources.1)? {
            let _ = self.sealed[n.exe_at].set(Sealed::File(sums));
        }
        Ok(())
    }

    fn finish(&self, draft: Draft, resources: [u8; 32]) -> Res<Option<Sums>> {
        let grows = draft.grows();
        let sums = draft.sign(resources)?;
        self.signed.fetch_add(1, Relaxed);
        self.grown.fetch_add(grows as usize, Relaxed);
        Ok(sums)
    }

    /// Notes how item `i` is sealed, signing it first if it is a loose Mach-O file.
    fn settle(&self, i: usize) -> Res<()> {
        let item = &self.items[i];
        let rel = std::str::from_utf8(&item.rel).map_err(|_| format!("{}: file name is not UTF-8", String::from_utf8_lossy(&item.rel)))?;
        let path = item.path(self.app);
        let bad = |e: io::Error| format!("{rel}: {e}");
        let _ = self.sealed[i].set(match item.kind {
            Kind::Link => {
                let to = fs::read_link(&path).map_err(bad)?.into_os_string().into_string();
                Sealed::Link(to.map_err(|_| format!("{rel}: link target is not UTF-8"))?)
            }
            _ => Sealed::File(self.sums(item, rel, &path)?),
        });
        Ok(())
    }

    fn sums(&self, item: &Item, rel: &str, path: &Path) -> Res<Sums> {
        if rel.ends_with(".dylib") && !macho::readable(path) {
            self.note(format!("not signed: {rel} (no Mach-O file)"));
        }
        if let Some(Known { sums: Some(sums), .. }) = files::recall(path, item) {
            self.known.fetch_add(1, Relaxed);
            return Ok(sums);
        }
        let file = Whole::open(path).map_err(|e| format!("{rel}: {e}"))?;
        if file.is_macho() && signable(rel) {
            let signed = macho::draft(path, self.asset, None, true).and_then(|d| {
                self.warn(&d, rel);
                self.finish(d, [0; 32])
            });
            match signed {
                Ok(sums) => return sums.ok_or_else(|| format!("{rel}: not hashed")),
                Err(e) if rel.ends_with(".dylib") => return Err(format!("Can't sign dylib {rel}: {e}")),
                Err(e) => self.note(format!("not signed: {rel} ({e})")),
            }
        }
        Ok(file.hash())
    }

    /// zsign GenerateCodeResources, except that links are sealed as links (as Apple's codesign
    /// does), not as copies of what they point to.
    fn code_resources(&self, n: &Node) -> Res<Vec<u8>> {
        let skip = if n.rel.is_empty() { 0 } else { n.rel.len() + 1 };
        let mut list = Vec::with_capacity(n.range.len());
        for i in n.range.clone().filter(|&i| i != n.res_at && i != n.exe_at && self.items[i].kind != Kind::Dir) {
            let rel = std::str::from_utf8(&self.items[i].rel[skip..]).map_err(|e| e.to_string())?;
            list.push((rel, self.sealed[i].get().ok_or_else(|| format!("{rel}: not hashed"))?));
        }
        list.par_sort_unstable_by_key(|e| e.0);

        let mut s = String::with_capacity(8192 + list.len() * 600);
        s.push_str(plists::HEAD);
        s.push_str("<dict>\n");
        for version in [1, 2] {
            let mut empty = true;
            s.push_str(if version == 1 { "\t<key>files</key>\n" } else { "\t<key>files2</key>\n" });
            for (rel, sealed) in &list {
                let v2_only_omits = rel.ends_with(".DS_Store") || *rel == "Info.plist" || *rel == "PkgInfo";
                if rel.ends_with(".lproj/locversion.plist") || (version == 2 && v2_only_omits) || (version == 1 && matches!(sealed, Sealed::Link(_))) {
                    continue;
                }
                if std::mem::take(&mut empty) {
                    s.push_str("\t<dict>\n");
                }
                let (key, optional) = (plists::esc(rel), rel.contains(".lproj/"));
                match sealed {
                    Sealed::File((sha1, _)) if version == 1 && !optional => {
                        data(&mut s, "\t\t", &key, sha1);
                        continue;
                    }
                    _ => push(&mut s, &["\t\t<key>", &key, "</key>\n\t\t<dict>\n"]),
                }
                match sealed {
                    Sealed::File((sha1, sha256)) => {
                        data(&mut s, "\t\t\t", "hash", sha1);
                        if version == 2 {
                            data(&mut s, "\t\t\t", "hash2", sha256);
                        }
                    }
                    Sealed::Link(to) => push(&mut s, &["\t\t\t<key>symlink</key>\n\t\t\t<string>", &plists::esc(to), "</string>\n"]),
                }
                if optional {
                    s.push_str("\t\t\t<key>optional</key>\n\t\t\t<true/>\n");
                }
                s.push_str("\t\t</dict>\n");
            }
            s.push_str(if empty { "\t<dict/>\n" } else { "\t</dict>\n" });
        }
        for (key, rules) in [("rules", RULES), ("rules2", RULES2)] {
            push(&mut s, &["\t<key>", key, "</key>\n"]);
            let mut d = Dictionary::new();
            for &(pattern, flag, weight) in rules {
                let mut rule = Dictionary::new();
                if !flag.is_empty() {
                    rule.insert(flag.into(), true.into());
                }
                if weight > 0.0 {
                    rule.insert("weight".into(), Value::Real(weight));
                }
                d.insert(pattern.into(), if rule.is_empty() { true.into() } else { rule.into() });
            }
            plists::value(&mut s, &d.into(), "\t");
        }
        s.push_str("</dict>\n");
        s.push_str(plists::TAIL);
        Ok(s.into_bytes())
    }
}

fn push(s: &mut String, parts: &[&str]) {
    parts.iter().for_each(|p| s.push_str(p));
}

fn data(s: &mut String, tabs: &str, key: &str, hash: &[u8]) {
    push(s, &[tabs, "<key>", key, "</key>\n", tabs, "<data>\n", tabs]);
    STANDARD.encode_string(hash, s);
    push(s, &["\n", tabs, "</data>\n"]);
}

/// Pattern, flag, weight
type Rules = &'static [(&'static str, &'static str, f64)];
const RULES: Rules = &[
    (r"^.*", "", 0.0),
    (r"^.*\.lproj/", "optional", 1000.0),
    (r"^.*\.lproj/locversion.plist$", "omit", 1100.0),
    (r"^Base\.lproj/", "", 1010.0),
    (r"^version.plist$", "", 0.0),
];
const RULES2: Rules = &[
    (r"^.*", "", 0.0),
    (r".*\.dSYM($|/)", "", 11.0),
    (r"^(.*/)?\.DS_Store$", "omit", 2000.0),
    (r"^.*\.lproj/", "optional", 1000.0),
    (r"^.*\.lproj/locversion.plist$", "omit", 1100.0),
    (r"^Base\.lproj/", "", 1010.0),
    (r"^Info\.plist$", "omit", 20.0),
    (r"^PkgInfo$", "omit", 20.0),
    (r"^embedded\.provisionprofile$", "", 20.0),
    (r"^version\.plist$", "", 20.0),
];
