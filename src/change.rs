//! Changes to an app before it is signed: its ID, name, version and icon, and what it loads.
//! ModifyBundleInfo and the functions around it in zsign's bundle.cpp.

use crate::{
    bundle, dylib,
    files::{self, Item, Kind, Stat, Whole},
    macho::{self, Edited},
    plists,
    sign::Res,
};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// What to change; by default nothing.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Changes {
    /// Bundle ID. Those of extensions and watch apps start with it, so they change too.
    pub id: Option<String>,
    /// The name below the icon, whatever language the phone is set to
    pub name: Option<String>,
    pub version: Option<String>,
    /// The oldest iOS that installs the app
    pub min_os: Option<String>,
    /// A PNG file
    pub icon: Option<PathBuf>,
    /// Dylibs to put into the app, which then loads them
    pub add: Vec<PathBuf>,
    /// The app starts even if it can't load them
    pub weak: bool,
    /// Extensions load them too: they are programs of their own
    pub in_extensions: bool,
    /// Dylibs to load no more, by file name or by all of the name that [`dylib::list`] gives. The
    /// files are deleted, unless it takes a search (`@rpath`) to find them.
    pub drop: Vec<String>,
    /// Shows the app's documents in Files
    pub share_files: bool,
    /// Lets models install it that are not on its list
    pub any_device: bool,
    pub no_extensions: bool,
    pub no_watch: bool,
}

const VERSIONS: [&str; 2] = ["CFBundleVersion", "CFBundleShortVersionString"];
const NAMES: [&str; 2] = ["CFBundleName", "CFBundleDisplayName"];
const ICONS: [&str; 2] = ["CFBundleIcons", "CFBundleIcons~ipad"];
/// How the app, and an extension two folders below it, call what is beside the app's executable
const BESIDE: &str = "@executable_path/";
const ABOVE: &str = "@executable_path/../../";

impl Changes {
    /// Changes an app folder, which has to be signed after that. Returns what the caller should
    /// know. Mistakes are found before any file is changed.
    pub fn apply(&self, app: &Path) -> Res<Vec<String>> {
        if *self == Changes::default() {
            return Ok(Vec::new());
        }
        self.check()?;
        let root = bundle::root(app, !self.drop.is_empty())?;
        let info_at = app.join("Info.plist");
        let old = dictionary(&info_at).ok_or("Can't read Info.plist")?;
        let icon = self.icon.as_ref().map(|p| open(p, "a PNG file", |b| b.starts_with(b"\x89PNG\r\n\x1a\n"))).transpose()?;
        let mut added: Vec<(&str, Whole)> = Vec::new();
        for p in &self.add {
            let name = p.file_name().and_then(|n| n.to_str()).ok_or_else(|| format!("{}: not a file name", p.display()))?;
            if name == root.exe || added.iter().any(|a| a.0 == name) || app.join(name).is_dir() {
                return Err(format!("{}: something else in the app has this name", p.display()));
            }
            added.push((name, open(p, "a dylib", macho::is_dylib)?));
            macho::has_room(p, false).then_some(()).ok_or_else(|| format!("{}: {}", p.display(), macho::NO_ROOM))?;
        }
        let items = files::tree(app, Stat::None)?;
        let names: Vec<&str> = added.iter().map(|a| a.0).collect();
        let (edited, unused) = self.edit_executables(app, &root.exe, &items, &names)?;

        Edited::write(edited)?;
        for (name, file) in &added {
            files::write_nofollow(&app.join(name), file)?;
        }
        let extensions = ["PlugIns", "Extensions"].iter().filter(|_| self.no_extensions);
        for name in extensions.chain(["Watch", "WatchKit", "com.apple.WatchPlaceholder"].iter().filter(|_| self.no_watch)) {
            match fs::remove_dir_all(app.join(name)) {
                Err(e) if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Err(format!("{name}: {e}")),
                _ => {}
            }
        }
        // other libraries may still load them, in several ways and from any folder (@rpath): a file stays
        // if its name is among the load commands of another one, or if it has a second name
        let left = if unused.is_empty() { Vec::new() } else { files::tree(app, Stat::None)? };
        for file in unused.iter().filter(|f| left.iter().any(|i| i.kind == Kind::File && i.rel == f.as_bytes())) {
            let (path, name) = (app.join(file), format!("/{}", file.rsplit('/').next().unwrap_or(file)));
            let needed = |i: &Item| match i.kind {
                Kind::Dir => false,
                Kind::File => i.rel != file.as_bytes() && dylib::names(&i.path(app), &name),
                Kind::Link => i.path(app).canonicalize().is_ok_and(|to| path.canonicalize().is_ok_and(|p| p == to)),
            };
            if !left.par_iter().any(needed) {
                files::remove(&path)?;
            }
        }
        let mut info = old.clone();
        for name in self.edit_info(&mut info, &root.id, &items) {
            icon.as_ref().map_or(Ok(()), |png| files::write_nofollow(&app.join(name), png))?;
        }
        self.edit_inner(app, &items, &old, &root.id)?;
        let notes = self.rename(app, &items)?;
        // last: until then a second try still finds the old ID
        if info != old {
            files::replace(&info_at, &plists::write(&info.into()))?;
        }
        Ok(notes)
    }

    fn check(&self) -> Res<()> {
        let text = |t: &str| !t.trim().is_empty() && !t.contains(char::is_control);
        let parts = |t: &str, of: fn(&u8) -> bool| t.split('.').all(|p| !p.is_empty() && p.as_bytes().iter().all(of));
        let check = |v: &Option<String>, what: &str, fits: &dyn Fn(&str) -> bool| match v {
            Some(v) if !fits(v) => Err(format!("{v:?}: not {what}")),
            _ => Ok(()),
        };
        check(&self.id, "a bundle ID", &|t| parts(t, |b| b.is_ascii_alphanumeric() || b"-_".contains(b)))?;
        check(&self.name, "a name", &text)?;
        check(&self.version, "a version", &text)?;
        check(&self.min_os, "an iOS version", &|t| parts(t, u8::is_ascii_digit))
    }

    /// The load commands of the app and its extensions as they are to be, not written yet; and the
    /// files that these don't load any more then. `added`: names of the new dylibs.
    fn edit_executables(&self, app: &Path, exe: &str, items: &[Item], added: &[&str]) -> Res<(Vec<Edited>, BTreeSet<String>)> {
        if added.is_empty() && self.drop.is_empty() {
            return Ok(Default::default());
        }
        let folders = items.iter().filter(|i| i.kind == Kind::Dir).filter_map(|i| std::str::from_utf8(&i.rel).ok());
        let extensions = folders.filter(|r| !self.no_extensions && bundle::is_extension(r)).filter_map(|r| bundle::node(app, r)).filter(|n| n.exe_is_macho(app));
        let all = std::iter::once((exe.to_string(), false)).chain(extensions.map(|n| (n.path(&n.exe), true)));
        let all: Vec<_> = all.map(|(rel, extension)| (dylib::list(&app.join(&rel)).unwrap_or_default(), rel, extension)).collect();
        // a path is one that `list` prints, or what the app itself calls the file
        let named = |d: &str, rel: &str, load: &str| {
            let same = || meant(exe, d).is_some_and(|file| meant(rel, load) == Some(file));
            if d.contains('/') { d == load || same() } else { load.starts_with('@') && load.rsplit('/').next() == Some(d) }
        };
        // the app and its extensions have different names for the same file: none of them may stay
        let mut unused = BTreeSet::new();
        for d in &self.drop {
            let files: Vec<_> = all.iter().flat_map(|(loads, rel, _)| loads.iter().filter(|l| named(d, rel, l)).map(move |l| meant(rel, l))).collect();
            if files.is_empty() {
                return Err(format!("the app doesn't load {d}"));
            }
            unused.extend(files.into_iter().flatten());
        }
        let mut edited = Vec::new();
        for (loads, rel, extension) in &all {
            let goes = |l: &&String| self.drop.iter().any(|d| named(d, rel, l)) || meant(rel, l).is_some_and(|f| unused.contains(&f));
            let out: BTreeSet<String> = loads.iter().filter(goes).cloned().collect();
            let prefix = if *extension { ABOVE } else { BESIDE };
            let new: Vec<String> = added.iter().filter(|_| !extension || self.in_extensions).map(|n| format!("{prefix}{n}")).collect();
            if *extension && out.is_empty() && new.is_empty() {
                continue; // but the app's own needs a look: has it room for a signature?
            }
            edited.push(Edited::new(&app.join(rel), |h| {
                dylib::take_out(h, &out);
                new.iter().all(|n| dylib::add(h, n, self.weak)) && h.has_room(0)
            })?);
        }
        // a framework without its executable would be a broken one
        unused.retain(|f| !f.contains(".framework/"));
        Ok((edited, unused))
    }

    /// The app's own Info.plist. New keys come in the same order as from zsign. Returns the names
    /// of the files that have the icon.
    fn edit_info(&self, info: &mut Dictionary, old: &str, items: &[Item]) -> Vec<String> {
        if self.share_files {
            info.insert("UISupportsDocumentBrowser".into(), true.into());
            info.insert("UIFileSharingEnabled".into(), true.into());
        }
        put(info, "MinimumOSVersion", &self.min_os);
        if self.any_device {
            info.retain(|k, _| k != "UISupportedDevices");
        }
        let icons = if self.icon.is_some() { icon_files(info, items) } else { Vec::new() };
        if let Some(new) = &self.id {
            put(info, "CFBundleIdentifier", &self.id);
            // iOS only accepts background tasks that are listed here. Their names often start with
            // the ID, and the code has them as they were, or puts them together from the new one.
            if let Some(tasks) = info.get_mut("BGTaskSchedulerPermittedIdentifiers").and_then(Value::as_array_mut) {
                let more: Vec<Value> = tasks.iter().filter_map(|t| Some(followed(t.as_string()?, old, new)?.into())).filter(|t| !tasks.contains(t)).collect();
                tasks.extend(more);
            }
        }
        NAMES.iter().for_each(|k| put(info, k, &self.name));
        VERSIONS.iter().for_each(|k| put(info, k, &self.version));
        icons
    }

    /// The extensions and watch apps in the app. `outer`: the app's old Info.plist, `old`: its ID.
    fn edit_inner(&self, app: &Path, items: &[Item], outer: &Dictionary, old: &str) -> Res<()> {
        let bundles = items.iter().filter(|i| i.kind == Kind::Dir && (i.rel.ends_with(b".app") || i.rel.ends_with(b".appex")));
        let bundles = bundles.filter_map(|i| {
            let path = i.path(app).join("Info.plist");
            Some((std::str::from_utf8(&i.rel).is_ok_and(bundle::is_extension), dictionary(&path)?, path))
        });
        let bundles: Vec<(bool, Dictionary, PathBuf)> = bundles.collect();
        let ids: Vec<_> = bundles.iter().map(|(extension, d, _)| (d.get("CFBundleIdentifier").and_then(Value::as_string), *extension)).collect();
        let ids = inner_ids(&ids, old, self.id.as_deref().unwrap_or(old));
        for ((_, before, path), id) in bundles.iter().zip(ids) {
            let mut info = before.clone();
            if let Some(new) = &self.id {
                let follow = |v: Option<&mut Value>| {
                    if let Some(v) = v {
                        if let Some(id) = v.as_string().and_then(|id| followed(id, old, new)) {
                            *v = id.into();
                        }
                    }
                };
                put(&mut info, "CFBundleIdentifier", &id);
                follow(info.get_mut("WKCompanionAppBundleIdentifier"));
                let attributes = info.get_mut("NSExtension").and_then(|v| v.as_dictionary_mut()?.get_mut("NSExtensionAttributes"));
                follow(attributes.and_then(|v| v.as_dictionary_mut()?.get_mut("WKAppBundleIdentifier")));
                follow(info.get_mut("EXAppExtensionAttributes").and_then(|v| v.as_dictionary_mut()?.get_mut("EXExtensionPointIdentifier")));
            }
            // Apple wants the same version everywhere
            for k in VERSIONS {
                if info.get(k).is_some_and(|v| Some(v) == outer.get(k)) {
                    put(&mut info, k, &self.version);
                }
            }
            if info != *before {
                files::replace(path, &plists::write(&info.into()))?;
            }
        }
        // the kinds of extensions that the app itself defines are named after it
        for i in items.iter().filter(|i| i.kind == Kind::File && i.rel.ends_with(b".appexpt")) {
            let path = i.path(app);
            let (Some(new), Some(before)) = (&self.id, dictionary(&path)) else { continue };
            let points: Dictionary = before.iter().map(|(id, v)| (followed(id, old, new).unwrap_or_else(|| id.clone()), v.clone())).collect();
            if points != before {
                files::replace(&path, &plists::write(&points.into()))?;
            }
        }
        Ok(())
    }

    /// The names in the app's language files, which come before those in Info.plist.
    fn rename(&self, app: &Path, items: &[Item]) -> Res<Vec<String>> {
        let mut notes = Vec::new();
        let language = |i: &&Item| i.kind == Kind::File && i.rel.strip_suffix(b".lproj/InfoPlist.strings").is_some_and(|n| !n.contains(&b'/'));
        for i in items.iter().filter(|i| self.name.is_some() && language(i)) {
            let path = i.path(app);
            let Some(mut d) = Whole::open(&path).ok().and_then(|f| strings(&f)) else {
                notes.push(format!("can't read {}: the old name may stay in that language", String::from_utf8_lossy(&i.rel)));
                continue;
            };
            let has: Vec<&str> = NAMES.into_iter().filter(|k| d.contains_key(k)).collect();
            if !has.is_empty() {
                has.iter().for_each(|k| put(&mut d, k, &self.name));
                files::replace(&path, &plists::write(&d.into()))?;
            }
        }
        Ok(notes)
    }
}

/// `id` with the new ID in the place of the old one, if it is that or starts with it. com.a.bc
/// doesn't belong to com.a.b.
fn followed(id: &str, old: &str, new: &str) -> Option<String> {
    let rest = id.strip_prefix(old).filter(|r| r.is_empty() || r.starts_with('.'))?;
    Some(format!("{new}{rest}"))
}

/// The IDs of the bundles in an app once its own, `old`, is `new`. `all`: what they are now, and
/// whether that is one of the app's own extensions. iOS refuses such a one if it isn't named after the
/// app (somebody changed only its ID before), or if something else has the same ID.
fn inner_ids(all: &[(Option<&str>, bool)], old: &str, new: &str) -> Vec<Option<String>> {
    let mut ids: Vec<Option<String>> = all.iter().map(|(id, _)| id.map(|id| followed(id, old, new).unwrap_or_else(|| id.into()))).collect();
    for (n, (before, extension)) in all.iter().enumerate() {
        let Some(before) = before.filter(|_| *extension) else { continue };
        let good = |ids: &[Option<String>], id: &str| id.strip_prefix(new).is_some_and(|r| r.starts_with('.')) && !ids.iter().enumerate().any(|(m, other)| m != n && other.as_deref() == Some(id));
        if ids[n].as_ref().is_some_and(|id| good(&ids, id)) {
            continue;
        }
        let mut id = format!("{new}.{}", before.rsplit('.').next().unwrap_or_default());
        while !good(&ids, &id) {
            id.push('2');
        }
        ids[n] = Some(id);
    }
    ids
}

/// The file in the app that the executable at `rel` loads by this name, if that is plain to see.
fn meant(rel: &str, load: &str) -> Option<String> {
    let mut name = load.strip_prefix(BESIDE).or(load.strip_prefix("@loader_path/"))?;
    let mut path: Vec<&str> = rel.split('/').collect();
    path.pop();
    while let Some(rest) = name.strip_prefix("../") {
        path.pop()?;
        name = rest;
    }
    path.push(name);
    (!name.contains("..")).then(|| path.join("/")) // not that of a folder which may be a link
}

fn put(d: &mut Dictionary, key: &str, v: &Option<String>) {
    if let Some(v) = v {
        d.insert(key.into(), v.as_str().into());
    }
}

fn open(path: &Path, what: &str, fits: fn(&[u8]) -> bool) -> Res<Whole> {
    let file = Whole::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if fits(&file) { Ok(file) } else { Err(format!("{}: not {what}", path.display())) }
}

fn dictionary(path: &Path) -> Option<Dictionary> {
    plists::read(&Whole::open(path).ok()?).ok()?.into_dictionary()
}

/// A language file: a property list, or text with lines like "key" = "value";
fn strings(data: &[u8]) -> Option<Dictionary> {
    if let Some(d) = plists::read(data).ok().and_then(Value::into_dictionary) {
        return Some(d);
    }
    let wide = |of: fn([u8; 2]) -> u16| String::from_utf16(&data[2..].as_chunks().0.iter().map(|c| of(*c)).collect::<Vec<_>>()).ok();
    let text = match data {
        [0xff, 0xfe, ..] => wide(u16::from_le_bytes)?,
        [0xfe, 0xff, ..] => wide(u16::from_be_bytes)?,
        _ => std::str::from_utf8(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)).ok()?.into(),
    };
    plists::read(format!("{{{text}\n}}").as_bytes()).ok()?.into_dictionary()
}

/// The PNG files in the app's folder that are its icon, in all sizes. iOS prefers the icon in
/// Assets.car, so Info.plist no longer names that.
fn icon_files(info: &mut Dictionary, items: &[Item]) -> Vec<String> {
    // the app is untrusted: no name may lead out of it
    let listed = |v: Option<&Value>| -> Vec<String> {
        let all = v.map(|v| v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice)).unwrap_or_default();
        all.iter().filter_map(Value::as_string).map(|n| n.strip_suffix(".png").unwrap_or(n)).filter(|n| !n.is_empty() && !n.contains('/')).map(str::to_string).collect()
    };
    let mut names = Vec::new();
    for key in ICONS {
        let icon = info.get_mut(key).and_then(|v| v.as_dictionary_mut()?.get_mut("CFBundlePrimaryIcon")?.as_dictionary_mut());
        if let Some(icon) = icon {
            names.extend(listed(icon.get("CFBundleIconFiles")));
            icon.retain(|k, _| k != "CFBundleIconName");
        }
    }
    for key in ["CFBundleIconFiles", "CFBundleIconFile"] {
        if names.is_empty() {
            names = listed(info.get(key));
        }
    }
    if names.is_empty() {
        names.push("AppIcon60x60".to_string());
        for key in ICONS {
            let icon = Dictionary::from_iter([("CFBundleIconFiles".to_string(), Value::Array(vec![names[0].as_str().into()]))]);
            let mut icons = info.get(key).and_then(Value::as_dictionary).cloned().unwrap_or_default();
            icons.insert("CFBundlePrimaryIcon".into(), icon.into());
            info.insert(key.into(), icons.into());
        }
    }
    let of_icon = |f: &&str| f.strip_suffix(".png").is_some_and(|f| names.iter().any(|n| f.strip_prefix(n.as_str()).is_some_and(|size| size.is_empty() || size.starts_with(['@', '~']))));
    let mut files: Vec<String> = items.iter().filter(|i| i.kind != Kind::Dir).filter_map(|i| std::str::from_utf8(&i.rel).ok()).filter(of_icon).map(str::to_string).collect();
    if files.is_empty() {
        files.push(format!("{}@2x.png", names[0]));
    }
    files
}
