//! Changes an app before it is signed.

mod common;

use common::*;
use plist::{Dictionary, Value};
use rsign::{bundle::sign_folder, change::Changes, dylib, plists, verify};
use std::{
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    path::Path,
};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nmade up";
const SYSTEM: &str = "/usr/lib/libSystem.B.dylib";

fn read(p: &Path) -> Dictionary {
    plists::read(&fs::read(p).unwrap()).unwrap().into_dictionary().unwrap()
}

fn dictionary(entries: &[(&str, Value)]) -> Dictionary {
    entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn array(all: &[&str]) -> Value {
    Value::Array(all.iter().map(|s| (*s).into()).collect())
}

/// Adds to the Info.plist of a bundle.
fn more(bundle: &Path, entries: &[(&str, Value)]) {
    let mut d = read(&bundle.join("Info.plist"));
    d.extend(dictionary(entries));
    put(bundle, "Info.plist", &plists::write(&d.into()));
}

fn loads(exe: &Path) -> Vec<String> {
    dylib::list(exe).unwrap()
}

#[test]
fn everything_at_once() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let icons = |name: &str| dictionary(&[("CFBundlePrimaryIcon", dictionary(&[("CFBundleIconFiles", array(&["Icon60x60"])), ("CFBundleIconName", name.into())]).into()), ("other", 1.into())]);
    let tasks = array(&["kr.test.app.refresh", "kr.test.apple", "other"]);
    more(&app, &[("CFBundleVersion", "7".into()), ("CFBundleShortVersionString", "1.2".into()), ("CFBundleIcons", icons("AppIcon").into()), ("UISupportedDevices", array(&["iPhone1,1"])), ("BGTaskSchedulerPermittedIdentifiers", tasks), ("text", "a & b\n<c>".into())]);
    // an extension with another version, a watch app, and an extension that is not named after the app
    more(&app.join("PlugIns/W.appex"), &[("CFBundleVersion", "7".into()), ("CFBundleShortVersionString", "3".into())]);
    put(&app, "Watch/P.app/Info.plist", &info("kr.test.app.watch", "P"));
    put(&app, "Watch/P.app/P", &Slice::default().build());
    more(&app.join("Watch/P.app"), &[("WKCompanionAppBundleIdentifier", "kr.test.app".into())]);
    put(&app, "Watch/P.app/PlugIns/E.appex/Info.plist", &info("kr.test.app.watch.e", "E"));
    put(&app, "Watch/P.app/PlugIns/E.appex/E", &Slice::default().build());
    let attributes = dictionary(&[("NSExtensionAttributes", dictionary(&[("WKAppBundleIdentifier", "kr.test.app.watch".into())]).into())]);
    more(&app.join("Watch/P.app/PlugIns/E.appex"), &[("NSExtension", attributes.into())]);
    put(&app, "Extensions/S.appex/Info.plist", &info("kr.test.apple.Share", "S"));
    put(&app, "Extensions/S.appex/S", &Slice::default().build());
    // one inside another is not the app's
    put(&app, "PlugIns/W.appex/PlugIns/N.appex/Info.plist", &info("n.n", "N"));
    put(&app, "PlugIns/W.appex/PlugIns/N.appex/N", &Slice::default().build());
    // names in every form that a language file can have
    let text = "/* \"CFBundleName\" = \"no\"; */\n\"CFBundleDisplayName\" = \"Old \\\"name\\\"\"; // old\nCFBundleName = Old;\n\"NSCameraUsageDescription\" = \"사진\\n;}\";\n// end";
    let wide = |order: fn(u16) -> [u8; 2]| [0xfeff].into_iter().chain(text.encode_utf16()).flat_map(order).collect::<Vec<u8>>();
    let both = dictionary(&[("CFBundleDisplayName", "Old".into()), ("CFBundleName", "Old".into()), ("NSCameraUsageDescription", "사진\n;}".into())]);
    let mut binary = Vec::new();
    Value::from(both.clone()).to_writer_binary(&mut binary).unwrap();
    let forms = [text.as_bytes().to_vec(), [b"\xef\xbb\xbf", text.as_bytes()].concat(), wide(u16::to_le_bytes), wide(u16::to_be_bytes), binary, plists::write(&both.into())];
    for (i, data) in forms.iter().enumerate() {
        put(&app, &format!("l{i}.lproj/InfoPlist.strings"), data);
    }
    let same: [(&str, &[u8]); 4] = [("fr.lproj/InfoPlist.strings", b"\"NSCameraUsageDescription\" = \"x\";"), ("a.bundle/fr.lproj/InfoPlist.strings", text.as_bytes()), ("Icon60x60Other.png", b"x"), ("a.bundle/Icon60x60@2x.png", b"x")];
    same.iter().for_each(|(p, data)| put(&app, p, data));
    put(&app, "no.lproj/InfoPlist.strings", b"\"CFBundleName\" = \"");
    put(&app, "Icon60x60@2x.png", b"old");
    put(&app, "Icon60x60@3x~ipad.png", b"old");
    put(&t.0, "icon.png", PNG);
    put(&t.0, "a.dylib", &Slice::dylib().build());
    put(&t.0, "b", &fat(&[Slice::dylib().build(), Slice { bits64: false, ..Slice::dylib() }.build()]));

    let change = Changes {
        id: Some("com.new-id.app_2".into()),
        name: Some("새 <이름> & \"x\"".into()),
        version: Some("9.0 beta".into()),
        min_os: Some("15.0".into()),
        icon: Some(t.path("icon.png")),
        add: vec![t.path("a.dylib"), t.path("b")],
        weak: true,
        in_extensions: true,
        share_files: true,
        any_device: true,
        ..Changes::default()
    };
    let before = snapshot(&app);
    let notes = change.apply(&app).unwrap();
    assert!(notes.len() == 1 && notes[0].contains("no.lproj"), "{notes:?}");

    let new = read(&app.join("Info.plist"));
    let name: Value = change.name.clone().unwrap().into();
    let icon = dictionary(&[("CFBundlePrimaryIcon", dictionary(&[("CFBundleIconFiles", array(&["Icon60x60"]))]).into()), ("other", 1.into())]);
    let want = dictionary(&[
        ("CFBundleIdentifier", "com.new-id.app_2".into()),
        ("CFBundleExecutable", "App".into()),
        ("CFBundleVersion", "9.0 beta".into()),
        ("CFBundleShortVersionString", "9.0 beta".into()),
        ("CFBundleIcons", icon.into()),
        ("BGTaskSchedulerPermittedIdentifiers", array(&["kr.test.app.refresh", "kr.test.apple", "other", "com.new-id.app_2.refresh"])),
        ("text", "a & b\n<c>".into()),
        ("UISupportsDocumentBrowser", true.into()),
        ("UIFileSharingEnabled", true.into()),
        ("MinimumOSVersion", "15.0".into()),
        ("CFBundleName", name.clone()),
        ("CFBundleDisplayName", name.clone()),
    ]);
    assert_eq!(new, want);
    let extension = read(&app.join("PlugIns/W.appex/Info.plist"));
    assert_eq!(extension, dictionary(&[("CFBundleIdentifier", "com.new-id.app_2.W".into()), ("CFBundleExecutable", "W".into()), ("CFBundleVersion", "9.0 beta".into()), ("CFBundleShortVersionString", "3".into())]));
    let watch = read(&app.join("Watch/P.app/Info.plist"));
    assert_eq!((&watch["CFBundleIdentifier"], &watch["WKCompanionAppBundleIdentifier"]), (&"com.new-id.app_2.watch".into(), &"com.new-id.app_2".into()));
    let inner = read(&app.join("Watch/P.app/PlugIns/E.appex/Info.plist"));
    assert_eq!(inner["CFBundleIdentifier"], "com.new-id.app_2.watch.e".into());
    assert_eq!(inner["NSExtension"].as_dictionary().unwrap()["NSExtensionAttributes"].as_dictionary().unwrap()["WKAppBundleIdentifier"], "com.new-id.app_2.watch".into());
    assert_eq!(read(&app.join("Extensions/S.appex/Info.plist"))["CFBundleIdentifier"], "com.new-id.app_2.Share".into());
    for i in 0..forms.len() {
        let d = read(&app.join(format!("l{i}.lproj/InfoPlist.strings")));
        assert_eq!(d, dictionary(&[("CFBundleDisplayName", name.clone()), ("CFBundleName", name.clone()), ("NSCameraUsageDescription", "사진\n;}".into())]), "{i}");
    }
    for file in ["Icon60x60@2x.png", "Icon60x60@3x~ipad.png"] {
        assert_eq!(fs::read(app.join(file)).unwrap(), PNG);
    }
    assert_eq!(loads(&app.join("App")), [SYSTEM, "@executable_path/a.dylib", "@executable_path/b"]);
    for exe in ["PlugIns/W.appex/W", "Extensions/S.appex/S"] {
        assert_eq!(loads(&app.join(exe)), [SYSTEM, "@executable_path/../../a.dylib", "@executable_path/../../b"]);
    }
    // nothing else is different
    let changed = ["Info.plist", "App", "Icon60x60@2x.png", "Icon60x60@3x~ipad.png", "PlugIns/W.appex/W", "PlugIns/W.appex/Info.plist", "Extensions/S.appex/S", "Extensions/S.appex/Info.plist", "Watch/P.app/Info.plist", "Watch/P.app/PlugIns/E.appex/Info.plist", "ko.lproj/InfoPlist.strings", "a.dylib", "b"];
    let mut after = snapshot(&app);
    after.retain(|f| !before.contains(f));
    for (p, _) in &after {
        assert!(changed.iter().any(|c| Path::new(c) == p) || p.starts_with("l0.lproj") || p.to_str().unwrap().as_bytes()[1].is_ascii_digit(), "{}", p.display());
    }
    assert_eq!(after.len(), changed.len() + forms.len());

    let account = sign_folder(&app, &rsa().asset(), false).unwrap();
    assert!(!account.contains("refuse"), "{account}");
    verify::verify(&app).unwrap();
    // the same again changes nothing
    let once = snapshot(&app);
    Changes { add: vec![], ..change }.apply(&app).unwrap();
    assert!(snapshot(&app) == once);
}

#[test]
fn mistakes_change_nothing() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    put(&app, "App", &Slice { free: 100, ..Slice::default() }.build());
    put(&app, "PlugIns/W.appex/W", &Slice { free: 20, ..Slice::default() }.build());
    put(&t.0, "ok.dylib", &Slice::dylib().build());
    put(&t.0, "other/ok.dylib", &Slice::dylib().build());
    put(&t.0, "App", &Slice::dylib().build());
    put(&t.0, "Frameworks", &Slice::dylib().build());
    put(&t.0, &"long".repeat(20), &Slice::dylib().build());
    put(&t.0, "full.dylib", &Slice { free: 0, ..Slice::dylib() }.build());
    put(&t.0, "program", &Slice::default().build());
    put(&t.0, "text", b"text");
    let before = snapshot(&app);
    assert_eq!(Changes::default().apply(&app), Ok(vec![]));
    let text = |s: &str| Some(s.to_string());
    let add = |names: &[&str]| Changes { add: names.iter().map(|n| t.path(n)).collect(), ..Changes::default() };
    let mut bad: Vec<Changes> = ["", "a b", "com.*", ".a", "a.", "a..b", "한.글", "a/b"].map(|id| Changes { id: text(id), ..Changes::default() }).into();
    bad.extend(["", " ", "a\nb", "a\0"].map(|s| Changes { name: text(s), ..Changes::default() }));
    bad.extend(["", "1\t2"].map(|s| Changes { version: text(s), ..Changes::default() }));
    bad.extend(["", "15.", "iOS 15", "-1"].map(|s| Changes { min_os: text(s), ..Changes::default() }));
    bad.extend(["none", "text"].map(|s| Changes { icon: Some(t.path(s)), ..Changes::default() }));
    bad.extend([&["none"][..], &["text"], &["program"], &["full.dylib"], &["App"], &["Frameworks"], &["ok.dylib", "other/ok.dylib"], &["ok.dylib", "text"]].map(add));
    bad.push(Changes { drop: vec!["ok.dylib".into()], ..Changes::default() });
    bad.push(Changes { drop: vec!["libSystem.B.dylib".into()], ..Changes::default() }); // not one of the app's
    bad.push(add(&[&"long".repeat(20)])); // no room in the app
    bad.push(Changes { in_extensions: true, ..add(&["ok.dylib"]) }); // no room in the extension
    for mut c in bad {
        c.id = c.id.or(text("a.b")); // which alone would be fine
        assert!(c.apply(&app).is_err(), "{c:?}");
        assert!(snapshot(&app) == before, "{c:?}");
    }
    add(&["ok.dylib"]).apply(&app).unwrap();
    // an app that can't be signed afterwards
    put(&app, "App", &Slice { free: 15, ..Slice::default() }.build());
    let before = snapshot(&app);
    assert!(Changes { no_extensions: true, id: text("a.b"), ..Changes::default() }.apply(&app).unwrap_err().contains("no room"));
    assert!(snapshot(&app) == before);
    // nor if only an extension gets more room
    let lib = || vec!["@executable_path/g.dylib".to_string()];
    for exe in [Slice { free: 0, ..Slice::default() }.build(), fat(&[Slice { free: 0, dylibs: lib(), ..Slice::default() }.build(), Slice { free: 0, ..Slice::default() }.build()])] {
        put(&app, "App", &exe);
        put(&app, "PlugIns/W.appex/W", &Slice { dylibs: lib(), ..Slice::default() }.build());
        let before = snapshot(&app);
        assert!(Changes { drop: vec!["g.dylib".into()], name: text("New"), ..Changes::default() }.apply(&app).unwrap_err().contains("no room"));
        assert!(snapshot(&app) == before);
    }
    // or if the extension has no room, or can't be written: a file with other names gets a new one, next to it
    put(&app, "App", &Slice::default().build());
    fs::hard_link(app.join("App"), t.path("another")).unwrap();
    put(&app, "PlugIns/W.appex/W", &Slice { free: 20, ..Slice::default() }.build());
    assert!(Changes { in_extensions: true, ..add(&["ok.dylib"]) }.apply(&app).is_err());
    assert_eq!(fs::metadata(app.join("App")).unwrap().nlink(), 2);
    put(&app, "PlugIns/W.appex/W", &Slice::default().build());
    fs::hard_link(app.join("PlugIns/W.appex/W"), t.path("W")).unwrap();
    fs::set_permissions(app.join("PlugIns/W.appex"), fs::Permissions::from_mode(0o555)).unwrap();
    let before = snapshot(&app);
    if fs::write(app.join("PlugIns/W.appex/new"), "").is_err() { // root can
        assert!(Changes { in_extensions: true, ..add(&["ok.dylib"]) }.apply(&app).unwrap_err().contains("W.appex/W: "));
        assert!(snapshot(&app) == before);
    }
    fs::set_permissions(app.join("PlugIns/W.appex"), fs::Permissions::from_mode(0o755)).unwrap();
    // no app
    fs::write(app.join("App"), "text").unwrap();
    assert!(Changes { id: text("a.b"), ..Changes::default() }.apply(&app).is_err());
    assert!(Changes { id: text("a.b"), ..Changes::default() }.apply(&t.path("text")).is_err());
}

#[test]
fn loads_no_more() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let exe = |names: &[&str]| Slice { dylibs: names.iter().map(|n| n.to_string()).collect(), ..Slice::default() }.build();
    put(&app, "App", &exe(&[SYSTEM, "@executable_path/a.dylib", "@rpath/b.dylib", "@executable_path/Frameworks/c.dylib", "@executable_path/Frameworks/D.framework/D", "@executable_path/link/e.dylib", "@executable_path//f.dylib"]));
    put(&app, "PlugIns/W.appex/W", &exe(&["@executable_path/../../a.dylib", SYSTEM, "@executable_path/a.dylib", "@executable_path/../../Frameworks/c.dylib"]));
    let files = ["a.dylib", "Frameworks/b.dylib", "Frameworks/c.dylib", "Frameworks/D.framework/D", "PlugIns/W.appex/a.dylib"];
    files.iter().for_each(|f| put(&app, f, &Slice::dylib().build()));
    put(&t.0, "outside/e.dylib", b"not the app's");
    symlink(t.path("outside"), app.join("link")).unwrap();
    let left = |files: &[&str]| files.iter().map(|f| app.join(f).exists()).collect::<Vec<_>>();
    let without = |names: &[&str]| Changes { drop: names.iter().map(|n| n.to_string()).collect(), ..Changes::default() }.apply(&app);
    without(&["a.dylib", "@rpath/b.dylib"]).unwrap();
    assert_eq!(loads(&app.join("App")), [SYSTEM, "@executable_path/Frameworks/c.dylib", "@executable_path/Frameworks/D.framework/D", "@executable_path/link/e.dylib", "@executable_path//f.dylib"]);
    assert_eq!(loads(&app.join("PlugIns/W.appex/W")), [SYSTEM, "@executable_path/../../Frameworks/c.dylib"]);
    assert_eq!(left(&files), [false, true, true, true, false]);
    // files outside, and in frameworks, stay
    without(&["@executable_path/Frameworks/c.dylib", "D", "e.dylib", "f.dylib", "@executable_path/Frameworks/D.framework/D"]).unwrap();
    assert_eq!((loads(&app.join("App")), loads(&app.join("PlugIns/W.appex/W"))), (vec![SYSTEM.to_string()], vec![SYSTEM.to_string()]));
    assert_eq!(left(&files), [false, true, false, true, false]);
    assert!(t.path("outside/e.dylib").exists());
    assert!(without(&["a.dylib"]).is_err());
    // it has several names: each is right, and then none may stay
    let names = ["@executable_path/g.dylib", "@loader_path/g.dylib", "@executable_path/../../g.dylib"];
    for name in names {
        put(&app, "App", &exe(&[names[0], SYSTEM, names[1]]));
        put(&app, "PlugIns/W.appex/W", &exe(&[names[2], SYSTEM]));
        put(&app, "g.dylib", &Slice::dylib().build());
        without(&[name]).unwrap();
        assert_eq!((loads(&app.join("App")), loads(&app.join("PlugIns/W.appex/W"))), (vec![SYSTEM.to_string()], vec![SYSTEM.to_string()]));
        assert!(!app.join("g.dylib").exists());
    }
    // one of the extension's own with the same name is another file
    put(&app, "PlugIns/W.appex/W", &exe(&[names[0]]));
    put(&app, "PlugIns/W.appex/g.dylib", &Slice::dylib().build());
    assert!(without(&[names[2]]).unwrap_err().contains("doesn't load"));
    assert_eq!(loads(&app.join("PlugIns/W.appex/W")), [names[0]]);
    // that of the app has this name also if only the extension loads it
    put(&app, "PlugIns/W.appex/W", &exe(&[names[2]]));
    put(&app, "g.dylib", &Slice::dylib().build());
    without(&[names[0]]).unwrap();
    assert_eq!((loads(&app.join("PlugIns/W.appex/W")), left(&["g.dylib", "PlugIns/W.appex/g.dylib"])), (vec![], vec![false, true]));
    // the file stays while another library needs it, or if it has another name
    let needs = Slice { dylibs: vec!["@rpath/g.dylib".into()], ..Slice::dylib() }.build();
    let mut exports = needs.clone();
    let command = needs.windows(14).position(|w| w == b"@rpath/g.dylib").unwrap() - 24;
    exports[command..command + 4].copy_from_slice(&0x8000_001fu32.to_le_bytes()); // LC_REEXPORT_DYLIB
    let similar = Slice { dylibs: vec!["/usr/lib/libg.dylib".into()], ..Slice::dylib() }.build();
    for (library, link) in [(needs, false), (exports, false), (similar, true)] {
        put(&app, "App", &exe(&[names[0], SYSTEM]));
        put(&app, "g.dylib", &Slice::dylib().build());
        put(&app, "Frameworks/b.dylib", &library);
        if link {
            symlink("../g.dylib", app.join("Frameworks/h.dylib")).unwrap();
        }
        without(&["g.dylib"]).unwrap();
        assert_eq!((loads(&app.join("App")), left(&["g.dylib"])), (vec![SYSTEM.to_string()], vec![true]));
    }
    // `..` behind a folder that is a link is somewhere else
    put(&app, "real/g.dylib", &Slice::dylib().build());
    fs::create_dir(app.join("real/sub")).unwrap();
    symlink("real/sub", app.join("short")).unwrap();
    fs::remove_file(app.join("Frameworks/h.dylib")).unwrap();
    put(&app, "App", &exe(&[names[0]]));
    without(&["g.dylib"]).unwrap();
    assert_eq!(left(&["g.dylib"]), [false]);
    put(&app, "g.dylib", &Slice::dylib().build());
    put(&app, "App", &exe(&["@executable_path/short/../g.dylib", SYSTEM]));
    put(&app, "PlugIns/W.appex/W", &exe(&[names[2]]));
    without(&["@executable_path/short/../g.dylib"]).unwrap();
    assert_eq!((loads(&app.join("App")), loads(&app.join("PlugIns/W.appex/W"))), (vec![SYSTEM.to_string()], vec![names[2].to_string()]));
    assert_eq!(left(&["g.dylib", "real/g.dylib"]), [true, true]);
    // there was no room for the command of the signature, but now there is
    put(&app, "App", &Slice { free: 0, dylibs: vec!["@executable_path/h.dylib".into()], ..Slice::default() }.build());
    without(&["h.dylib"]).unwrap();
    sign_folder(&app, &rsa().asset(), false).unwrap();
    put(&app, "App", &exe(&[SYSTEM]));

    // another one in its place
    put(&t.0, "x.dylib", &Slice::dylib().build());
    let add = Changes { add: vec![t.path("x.dylib")], ..Changes::default() };
    add.apply(&app).unwrap();
    put(&t.0, "x.dylib", &Slice { code: 5000, ..Slice::dylib() }.build());
    Changes { drop: vec!["x.dylib".into()], ..add }.apply(&app).unwrap();
    assert_eq!(loads(&app.join("App")), [SYSTEM, "@executable_path/x.dylib"]);
    assert_eq!(fs::read(app.join("x.dylib")).unwrap(), fs::read(t.path("x.dylib")).unwrap());
    sign_folder(&app, &rsa().asset(), false).unwrap();
    verify::verify(&app).unwrap();
}

/// Folders of extensions and watch apps go as they are, also if they are links.
#[test]
fn without_extensions() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    put(&app, "Watch/P.app/Info.plist", &info("kr.test.app.watch", "P"));
    put(&t.0, "outside/x", b"x");
    symlink(t.path("outside"), app.join("Extensions")).unwrap();
    put(&t.0, "ok.dylib", &Slice::dylib().build());
    // they are not in the way, whatever is wrong with them
    put(&app, "PlugIns/W.appex/W", &Slice { free: 0, ..Slice::default() }.build());
    Changes { no_extensions: true, in_extensions: true, add: vec![t.path("ok.dylib")], ..Changes::default() }.apply(&app).unwrap();
    let there = |n: &str| fs::symlink_metadata(app.join(n)).is_ok();
    assert!(!there("PlugIns") && !there("Extensions") && there("Watch") && t.path("outside/x").exists());
    Changes { no_watch: true, ..Changes::default() }.apply(&app).unwrap();
    assert!(!there("Watch"));
    sign_folder(&app, &rsa().asset(), false).unwrap();
    verify::verify(&app).unwrap();
}

/// Where the icon's files are, for all the ways to name them.
#[test]
fn icons() {
    let one = |files: Value| Value::from(dictionary(&[("CFBundlePrimaryIcon", dictionary(&[("CFBundleIconFiles", files)]).into())]));
    let fresh = "AppIcon60x60@2x.png";
    for (entries, there, want) in [
        (vec![], vec!["AppIcon60x60@3x.png"], vec!["AppIcon60x60@3x.png"]),
        (vec![], vec![], vec![fresh]),
        (vec![("CFBundleIcons", one(array(&["A"]))), ("CFBundleIcons~ipad", one(array(&["A", "B"])))], vec!["A@2x.png", "B~ipad.png", "Apple.png"], vec!["A@2x.png", "B~ipad.png"]),
        (vec![("CFBundleIcons", one(array(&["A"])))], vec![], vec!["A@2x.png"]),
        (vec![("CFBundleIconFiles", array(&["Icon.png", "Icon@2x.png"]))], vec!["Icon.png", "Icon@2x.png"], vec!["Icon.png", "Icon@2x.png"]),
        (vec![("CFBundleIconFile", "Icon.png".into())], vec!["Icon.png"], vec!["Icon.png"]),
        // from an untrusted file
        (vec![("CFBundleIcons", one(array(&["../out", "/tmp/out", ""])))], vec![], vec![fresh]),
        (vec![("CFBundleIcons", one("A".into()))], vec![], vec!["A@2x.png"]),
        (vec![("CFBundleIcons", "A".into())], vec![], vec![fresh]),
    ] {
        let t = Tmp::new();
        let app = t.path("T.app");
        put(&app, "Info.plist", &info("a.b", "T"));
        put(&app, "T", &Slice::default().build());
        put(&t.0, "icon.png", PNG);
        more(&app, &entries);
        there.iter().for_each(|f| put(&app, f, b"old"));
        let before = snapshot(&t.0).len();
        Changes { icon: Some(t.path("icon.png")), ..Changes::default() }.apply(&app).unwrap();
        let new: Vec<_> = snapshot(&app).into_iter().filter(|f| f.1 == PNG).map(|f| f.0.to_str().unwrap().to_string()).collect();
        assert_eq!(new, want, "{entries:?}");
        assert_eq!(snapshot(&t.0).len(), before + want.len() - there.iter().filter(|f| want.contains(f)).count());
        let named = read(&app.join("Info.plist"));
        assert!(entries.first().is_some_and(|e| e.0.starts_with("CFBundleIconFile")) || named.contains_key("CFBundleIcons"));
    }
}

/// What was wrong before is told, as nobody asked to change it.
#[test]
fn an_extension_with_a_foreign_id() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    put(&app, "PlugIns/W.appex/Info.plist", &info("kr.test.apple.W", "W"));
    let account = sign_folder(&app, &rsa().asset(), false).unwrap();
    assert!(account.contains("refuse") && account.contains("PlugIns/W.appex, kr.test.apple.W"), "{account}");
    let set = |id: &str| Changes { id: Some(id.into()), ..Changes::default() }.apply(&app).unwrap();
    set("kr.test.app");
    assert!(!sign_folder(&app, &rsa().asset(), false).unwrap().contains("refuse"));
    // several, which would get the same one; and one with the ID of the app itself
    for (name, id) in [("A", "one.W"), ("B", "two.W"), ("C", "kr.test.app"), ("D", "kr.test.app.two")] {
        put(&app, &format!("PlugIns/{name}.appex/Info.plist"), &info(id, name));
        put(&app, &format!("PlugIns/{name}.appex/{name}"), &Slice::default().build());
    }
    set("com.two");
    let ids = || ["A", "B", "C", "D", "W"].map(|n| read(&app.join(format!("PlugIns/{n}.appex/Info.plist")))["CFBundleIdentifier"].as_string().unwrap().to_string());
    assert_eq!(ids(), ["com.two.W2", "com.two.W22", "com.two.app", "com.two.two", "com.two.W"]);
    // one that already has the ID that another one gets; and all stay if it is the same
    put(&app, "PlugIns/A.appex/Info.plist", &info("com.new.W", "A"));
    for _ in 0..2 {
        set("com.new");
        assert_eq!(ids(), ["com.new.W2", "com.new.W22", "com.new.app", "com.new.two", "com.new.W"]);
    }
    assert!(!sign_folder(&app, &rsa().asset(), false).unwrap().contains("refuse"));
    // the one that others have is not in an extension of the app itself
    put(&app, "PlugIns/A.appex/Info.plist", &info("com.new.watch.W", "A"));
    put(&app, "Watch/P.app/Info.plist", &info("a.b.watch", "P"));
    put(&app, "Watch/P.app/PlugIns/W.appex/Info.plist", &info("a.b.watch.W", "W"));
    set("a.b");
    let watch = read(&app.join("Watch/P.app/PlugIns/W.appex/Info.plist"))["CFBundleIdentifier"].clone();
    assert_eq!((ids()[0].as_str(), watch), ("a.b.W2", "a.b.watch.W".into()));
    // named like the app, whose new ID is the start of the old one; and one that has none
    put(&app, "PlugIns/C.appex/Info.plist", &info("a.b", "C"));
    put(&app, "PlugIns/E.appex/Info.plist", &plists::write(&dictionary(&[("CFBundleExecutable", "E".into())]).into()));
    set("a");
    assert_eq!(ids()[2], "a.b");
    assert!(!read(&app.join("PlugIns/E.appex/Info.plist")).contains_key("CFBundleIdentifier"));
}

/// An app can take extensions of a kind of its own. The kind is named after the app: in a file of
/// the app, and in each extension that is one.
#[test]
fn kinds_of_extensions_that_the_app_defines() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let kinds = ["kr.test.app.filters", "kr.test.apple.filters", "com.apple.widgetkit-extension"];
    for (name, kind) in ["A", "B", "C"].iter().zip(kinds) {
        let at = app.join(format!("Extensions/{name}.appex"));
        put(&at, "Info.plist", &info(&format!("kr.test.app.{name}"), name));
        put(&at, name, &Slice::default().build());
        more(&at, &[("EXAppExtensionAttributes", dictionary(&[("EXExtensionPointIdentifier", kind.into())]).into())]);
    }
    let points = |ids: [&str; 2]| dictionary(&ids.map(|id| (id, dictionary(&[("EXExtensionPointName", "filters".into())]).into())));
    put(&app, "Extensions/App.appexpt", &plists::write(&points([kinds[0], kinds[1]]).into()));
    put(&app, "Extensions/damaged.appexpt", b"<plist>");
    Changes { id: Some("n.m".into()), ..Changes::default() }.apply(&app).unwrap();
    let kind = |name| read(&app.join(format!("Extensions/{name}.appex/Info.plist")))["EXAppExtensionAttributes"].as_dictionary().unwrap()["EXExtensionPointIdentifier"].clone();
    assert_eq!(["A", "B", "C"].map(kind), ["n.m.filters", kinds[1], kinds[2]].map(Value::from));
    assert_eq!(read(&app.join("Extensions/App.appexpt")), points(["n.m.filters", kinds[1]]));
    assert_eq!(fs::read(app.join("Extensions/damaged.appexpt")).unwrap(), b"<plist>");
}
