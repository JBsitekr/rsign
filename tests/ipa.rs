//! Zips as other tools make them, and as an attacker would.

mod common;

use common::*;
use rsign::{pack, verify, zip as ipa};
use std::{
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::Path,
};

fn unpack(t: &Tmp, name: &str, data: &[u8]) -> Result<std::path::PathBuf, String> {
    let (from, to) = (t.path(&format!("{name}.ipa")), t.path(name));
    fs::write(&from, data).unwrap();
    ipa::extract(&from, &to, None).map(|_| to)
}

#[test]
fn normal_archives() {
    let t = Tmp::new();
    let text = b"text ".repeat(1000);
    let exe = Slice { code: 5_000_000, ..Slice::default() }.build();
    let big = vec![9; 3_000_000];
    let out = unpack(&t, "a", &zip(&[
        Entry { data: vec![], size: 0, crc: 0, mode: 0o040755, ..Entry::stored("Payload/A.app/empty/", b"") },
        Entry::deflated("Payload/A.app/t", &text),
        Entry { mode: 0o100755, ..Entry::deflated("Payload/A.app/exe", &exe) },
        Entry { mode: 0, ..Entry::deflated("Payload\\A.app\\windows", &big) },
        Entry::stored("Payload/A.app/s", b"s"),
        Entry::deflated("Payload/A.app/zero", b""),
        Entry { method: 8, ..Entry::stored("Payload/A.app/nothing", b"") },
        Entry::link("Payload/A.app/l", "empty"),
        Entry::stored("__MACOSX/Payload/._A.app", b"junk"),
    ])).unwrap().join("Payload/A.app");
    for (f, want) in [("t", &text[..]), ("exe", &exe), ("windows", &big), ("s", b"s"), ("zero", b""), ("nothing", b"")] {
        assert!(fs::read(out.join(f)).unwrap() == want, "{f}");
    }
    let mode = |f: &str| fs::metadata(out.join(f)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("exe"), mode("t")), (0o755, 0o644));
    assert!(out.join("empty").is_dir() && fs::read_link(out.join("l")).unwrap() == Path::new("empty") && !t.path("a/__MACOSX").exists());
}

#[test]
fn damaged_archives_are_errors() {
    let t = Tmp::new();
    let text = b"text ".repeat(1000);
    let exe = Slice { code: 3_000_000, ..Slice::default() }.build();
    let ok = Entry::deflated("a", &text);
    let big = Entry::deflated("exe", &exe);
    let cases = [
        ("crc", vec![Entry { crc: 1, ..ok.clone() }]),
        ("longer than said", vec![Entry { size: 100, ..ok.clone() }]),
        ("shorter than said", vec![Entry { size: 5001, ..ok.clone() }]),
        ("nothing there", vec![Entry { data: vec![], ..ok.clone() }, Entry { data: vec![], size: 5, ..ok.clone() }]),
        ("cut off", vec![Entry { data: ok.data[..ok.data.len() / 2].to_vec(), ..ok.clone() }]),
        ("noise", vec![Entry { data: vec![0xff; 50], ..ok.clone() }]),
        ("stored with two sizes", vec![Entry { size: 3, ..Entry::stored("a", b"four") }]),
        ("big: crc", vec![Entry { crc: 1, ..big.clone() }]),
        ("big: longer", vec![Entry { size: big.size - 1, ..big.clone() }]),
        ("big: shorter", vec![Entry { size: big.size + 1, ..big.clone() }]),
        ("big: noise", vec![Entry { data: [&big.data[..5000], &[0xff; 5000]].concat(), ..big.clone() }]),
        ("claims 4 GB", vec![Entry { size: 0xffff_fff0, ..ok.clone() }]),
        ("encrypted", vec![Entry { flags: 1, ..ok.clone() }]),
        ("method", vec![Entry { method: 12, ..ok.clone() }]),
        ("same bytes twice", vec![Entry { data: vec![0; 5000], ..Entry::stored("a", &[0; 5000]) }, Entry { at: Some(0), ..Entry::stored("b", &[0; 5000]) }]),
        ("file is also a folder", vec![Entry::stored("a", b"1"), Entry::stored("a/b", b"2")]),
        ("no name", vec![Entry { at: Some(0xffff_ff00), ..Entry::stored("a", b"1") }]),
    ];
    for (i, (what, entries)) in cases.iter().enumerate() {
        assert!(unpack(&t, &format!("{i}"), &zip(entries)).is_err(), "{what}");
    }
    let good = zip(&[ok, Entry::stored("b", b"b")]);
    for n in 0..good.len() {
        assert!(unpack(&t, "short", &good[..n]).is_err(), "{n}");
    }
}

#[test]
fn stays_in_the_destination() {
    let t = Tmp::new();
    put(&t.0, "outside/keep", b"mine");
    for (i, name) in ["../outside/keep", "/etc/x", "a/../../outside/keep", "..\\outside\\keep", "a\0b", ".."].iter().enumerate() {
        assert!(unpack(&t, &format!("n{i}"), &zip(&[Entry::stored(name, b"evil")])).is_err(), "{name:?}");
    }
    // links that lead out are left out; nothing is written through a link
    let out = unpack(&t, "links", &zip(&[
        Entry::link("abs", "/etc"),
        Entry::link("up", "../outside"),
        Entry::link("deep/up", "../../outside"),
        Entry::link("step", "."),
        Entry::link("trick", "step/../../outside"),
        Entry::link("fine", "deep/file"),
        Entry::stored("deep/file", b"f"),
    ])).unwrap();
    for bad in ["abs", "up", "deep/up", "trick"] {
        assert!(fs::symlink_metadata(out.join(bad)).is_err(), "{bad}");
    }
    assert_eq!(fs::read(out.join("fine")).unwrap(), b"f");
    let account = ipa::extract(&t.path("links.ipa"), &t.path("links2"), None).unwrap();
    assert!(account.contains("left out: deep/up") && !account.contains("fine"), "{account}");
    assert!(unpack(&t, "through", &zip(&[Entry::link("d", "../outside"), Entry::stored("d/keep", b"evil")])).is_ok());
    assert!(unpack(&t, "through2", &zip(&[Entry::link("d", "e"), Entry::stored("d/keep", b"evil")])).is_err());
    // a link that is already there
    fs::create_dir_all(t.path("old")).unwrap();
    std::os::unix::fs::symlink("../outside", t.path("old/d")).unwrap();
    std::os::unix::fs::symlink("../outside/keep", t.path("old/f")).unwrap();
    assert!(unpack(&t, "old", &zip(&[Entry::stored("d/keep", b"evil")])).is_err());
    unpack(&t, "old", &zip(&[Entry::stored("f", b"new")])).unwrap();
    assert_eq!(fs::read(t.path("old/f")).unwrap(), b"new");
    assert_eq!(fs::read(t.path("outside/keep")).unwrap(), b"mine");
}

/// Names as a Korean or Chinese Windows writes them.
#[test]
fn names_that_are_not_utf8() {
    let t = Tmp::new();
    let korean = b"Payload/A.app/\xc7\xd1\xb1\xdb.txt"; // 한글.txt in CP949
    let entry = Entry { name: korean.to_vec(), ..Entry::stored("", b"x") };
    // WinRAR and others add the name in UTF-8. It counts if nobody has renamed the entry since.
    let field = |of: &[u8], name: &str| [&[0x75, 0x70, name.len() as u8 + 5, 0, 1][..], &rsign::hash::crc32(0, of).to_le_bytes(), name.as_bytes()].concat();
    let both = Entry { extra: [&[1, 0, 0, 0][..], &field(korean, "Payload/A.app/둘 다.txt")].concat(), ..entry.clone() };
    let renamed = Entry { extra: field(b"old", "old"), ..Entry::stored("Payload/A.app/new", b"z") };
    let out = unpack(&t, "a", &zip(&[entry.clone(), Entry::stored("Payload/A.app/한글.txt", b"y"), both, renamed])).unwrap();
    let names: Vec<_> = snapshot(&out).into_iter().filter_map(|f| f.0.into_os_string().into_string().unwrap().strip_prefix("Payload/A.app/").map(str::to_string)).collect();
    assert_eq!(names, ["new", "╟╤▒█.txt", "둘 다.txt", "한글.txt"]);
    assert!(unpack(&t, "b", &zip(&[Entry { extra: field(korean, "../evil"), ..entry }])).is_err());
    // nor into an IPA, which says that its names are (macOS has no such files)
    let app = out.join("Payload/A.app");
    if fs::write(app.join(std::ffi::OsStr::from_bytes(b"\xff")), b"").is_ok() {
        assert!(pack::write(&app, &t.path("c.ipa"), 1, None, None).unwrap_err().contains("not UTF-8"));
    }
}

/// Some tools write more entries than the count has room for, without the newer end record.
#[test]
fn many_entries_without_zip64() {
    let t = Tmp::new();
    for n in [65535, 65536 + 3] {
        // folders, so that nothing much is written: they are all the same
        let data = zip(&vec![Entry::stored("d/", b""); n]);
        unpack(&t, &format!("{n}"), &data).unwrap();
        let mut wrong = data.clone();
        let count = data.len() - 22 + 10;
        wrong[count] ^= 1;
        assert!(unpack(&t, "wrong", &wrong).is_err());
    }
}

#[test]
fn the_last_of_two_entries_counts() {
    let t = Tmp::new();
    let out = unpack(&t, "a", &zip(&[Entry::stored("x", b"first"), Entry::stored("./x", b"second")])).unwrap();
    assert_eq!(fs::read(out.join("x")).unwrap(), b"second");
}

/// Signed app → IPA → unpacked: still right, both ways of writing.
#[test]
fn there_and_back() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    rsign::bundle::sign_folder(&app, &rsa().asset(), false).unwrap();
    for level in [0, 1, 9] {
        let ipa = t.path(&format!("{level}.ipa"));
        pack::write(&app, &ipa, level, None, None).unwrap();
        verify::ipa_matches(&ipa, &app).unwrap();
        let out = unpack(&t, &format!("o{level}"), &fs::read(&ipa).unwrap()).unwrap();
        assert_eq!(snapshot(&out.join("Payload/T.app")), snapshot(&app));
        verify::verify(&out.join("Payload/T.app")).unwrap();
    }
    // a folder next to the app is not a part of it
    for (extra, same) in [("Payload", true), ("Payload/T", false), ("Pay", false)] {
        put(&t.0, "more.ipa", &zip(&[Entry::stored(&format!("{extra}/"), b""), Entry::stored("Payload/T.app/x", b"x")]));
        put(&t.0, "one/T.app/x", b"x");
        assert_eq!(verify::ipa_matches(&t.path("more.ipa"), &t.path("one/T.app")).is_ok(), same, "{extra}");
    }
    // a change after the plan is an error, not a broken archive
    let big = app.join("big.bin");
    for (data, old_time) in [(&[8; 300_000][..], false), (b"short", false), (b"longer", true)] {
        let plan = pack::Stream::plan(&app).unwrap();
        let mut buf = vec![0; plan.size as usize];
        assert_eq!(plan.read(0, &mut buf).unwrap(), buf.len());
        let time = fs::metadata(&big).unwrap().modified().unwrap();
        fs::write(&big, data).unwrap();
        if old_time {
            fs::File::options().write(true).open(&big).unwrap().set_modified(time).unwrap();
        }
        assert!(plan.read(0, &mut buf).is_err());
    }
}

/// A file that changes while the IPA is written, perhaps when half of it is read: that is an error, or the
/// IPA has all of the file as it was before.
#[test]
fn changed_while_packing() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let (big, empty) = (app.join("big.bin"), app.join("empty"));
    let changes: [(&str, &(dyn Fn() + Sync)); 3] = [
        ("big.bin", &|| fs::write(&big, vec![8; 3_000_000]).unwrap()),
        ("big.bin", &|| fs::File::options().write(true).open(&big).unwrap().set_len(1000).unwrap()),
        ("empty", &|| fs::write(&empty, "no longer").unwrap()),
    ];
    for (name, change) in changes {
        for (level, again) in [(0, false), (1, false), (1, true), (9, false)] {
            fs::write(&big, vec![7; 3_000_000]).unwrap();
            fs::write(&empty, "").unwrap();
            rsign::bundle::sign_folder(&app, &rsa().asset(), false).unwrap(); // remembers checksums
            let (ipa, old) = (t.path("new.ipa"), t.path("old.ipa"));
            pack::write(&app, &old, 1, None, None).unwrap();
            match pack::write(&app, &ipa, level, again.then_some(&old), Some(&|_| change())) {
                Ok(()) => {
                    assert!(again || name == "empty", "{name}, level {level}");
                    unpack(&t, "o", &fs::read(&ipa).unwrap()).unwrap(); // checks every CRC
                    fs::remove_dir_all(t.path("o")).unwrap();
                    fs::remove_file(&ipa).unwrap();
                }
                Err(e) => assert!(e.contains(&format!("{name}: changed while archiving")) && !ipa.exists(), "{e}"),
            }
        }
    }
}

/// The checksums kept from unpacking must never hide a change.
#[test]
fn changed_after_unpacking() {
    let t = Tmp::new();
    let src = t.path("T.app");
    sample_app(&src);
    let ipa = t.path("a.ipa");
    pack::write(&src, &ipa, 1, None, None).unwrap();
    let app = unpack(&t, "o", &fs::read(&ipa).unwrap()).unwrap().join("Payload/T.app");
    let same_length = vec![8; 300_000];
    fs::write(app.join("big.bin"), &same_length).unwrap();
    rsign::dylib::inject(&app.join("App"), "@rpath/x.dylib", true);
    rsign::bundle::sign_folder(&app, &rsa().asset(), false).unwrap();
    verify::verify(&app).unwrap();
    pack::write(&app, &ipa, 0, None, None).unwrap();
    verify::ipa_matches(&ipa, &app).unwrap();
    let out = unpack(&t, "o2", &fs::read(&ipa).unwrap()).unwrap().join("Payload/T.app"); // checks every CRC
    assert!(fs::read(out.join("big.bin")).unwrap() == same_length);
    // nor one right after signing the app, or only its executable, or after packing
    let exe = app.join("App");
    for signed in [Some(&app), Some(&exe), None] {
        if let Some(path) = signed {
            rsign::bundle::sign_folder(path, &rsa().asset(), false).unwrap();
        }
        let mut data = fs::read(&exe).unwrap();
        *data.last_mut().unwrap() ^= 1;
        fs::write(&exe, &data).unwrap();
        pack::write(&app, &ipa, 0, None, None).unwrap();
        verify::ipa_matches(&ipa, &app).unwrap();
    }
}

fn random(seed: u64) -> impl Iterator<Item = u64> {
    std::iter::successors(Some(seed), |x| {
        let x = x ^ x << 13;
        let x = x ^ x >> 7;
        Some(x ^ x << 17)
    })
}

/// Some tools deflate a file even if that makes it longer.
#[test]
fn stored_if_deflating_did_not_help() {
    let t = Tmp::new();
    let noise: Vec<u8> = random(1).take(50_000).flat_map(u64::to_le_bytes).collect();
    let longer = Entry::deflated("Payload/T.app/noise", &noise);
    assert!(longer.data.len() > noise.len());
    let app = unpack(&t, "o", &zip(&[longer, Entry::deflated("Payload/T.app/text", &[b'x'; 5000])])).unwrap().join("Payload/T.app");
    let new = t.path("new.ipa");
    pack::write(&app, &new, 1, Some(&t.path("o.ipa")), None).unwrap();
    verify::ipa_matches(&new, &app).unwrap();
    let new = fs::read(&new).unwrap();
    assert!(new.windows(noise.len()).any(|w| w == noise) && new.len() < noise.len() + 1000);
}

/// The code of executables that were signed is copied from the IPA, whatever it looks like.
#[test]
fn code_from_the_old_ipa() {
    let t = Tmp::new();
    let src = t.path("T.app");
    put(&src, "Info.plist", &info("kr.test.app", "App"));
    let exe = |s: Slice| {
        let mut exe = s.build();
        for (i, (b, x)) in exe[2000..s.code].as_chunks_mut().0.iter_mut().zip(random(s.code as u64)).enumerate() {
            // every eighth 64 KB can't be deflated
            *b = (if i >> 13 & 7 == 7 { x } else { x & 0x0f0f_3f3f_07ff_0f1f }).to_le_bytes();
        }
        exe
    };
    // one that has to grow and is written in parts, one with room, and one without a signature
    let all = [("App", exe(Slice { code: 66 << 20, ..Slice::default() })), ("a.dylib", exe(Slice { code: 5_000_000, space: Some(60_000), ..Slice::dylib() })), ("b.dylib", exe(Slice { code: 700_000, ..Slice::dylib() }))];
    all.iter().for_each(|(name, exe)| put(&src, name, exe));
    let (old, new) = (t.path("old.ipa"), t.path("new.ipa"));
    pack::write(&src, &old, 4, None, None).unwrap();
    let old_ipa = fs::read(&old).unwrap();
    let app = unpack(&t, "o", &old_ipa).unwrap().join("Payload/T.app");
    assert!(rsign::dylib::inject(&app.join("App"), "@executable_path/a.dylib", true));
    rsign::bundle::sign_folder(&app, &rsa().asset(), false).unwrap();
    pack::write(&app, &new, 1, Some(&old), None).unwrap();
    let new_ipa = fs::read(&new).unwrap();
    let out = unpack(&t, "o2", &new_ipa).unwrap().join("Payload/T.app");
    assert!(snapshot(&out) == snapshot(&app));
    verify::verify(&out).unwrap();
    // of App, a.dylib and b.dylib, which is the last one
    let kept = |from_end: usize, new: &[u8]| new.windows(64).any(|w| w == &old_ipa[old_ipa.len() - from_end..][..64]);
    assert_eq!([20 << 20, 1_500_000, 150_000].map(|at| kept(at, &new_ipa)), [true; 3]);
    // a changed byte in the code: nothing of it is copied
    let mut code = fs::read(app.join("a.dylib")).unwrap();
    code[2_500_000] ^= 1;
    fs::write(app.join("a.dylib"), &code).unwrap();
    pack::write(&app, &new, 1, Some(&old), None).unwrap();
    let new_ipa = fs::read(&new).unwrap();
    let out = unpack(&t, "o3", &new_ipa).unwrap().join("Payload/T.app");
    assert!(snapshot(&out) == snapshot(&app) && !kept(1_500_000, &new_ipa));
}
