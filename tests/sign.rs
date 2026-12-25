//! Signs made-up apps and checks the result with rsign::verify (tools/compare.sh checks real ones
//! against zsign).

mod common;

use common::*;
use openssl::{nid::Nid, x509::X509};
use rayon::prelude::*;
use rsign::{bundle::sign_folder, hash, macho, sign::Asset, verify};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
};

fn good(app: &Path) -> String {
    verify::verify(app).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_bit_of_everything() {
    for id in [rsa(), ec()] {
        let t = Tmp::new();
        let app = t.path("T.app");
        sample_app(&app);
        let account = sign_folder(&app, &id.asset(), false).unwrap();
        assert!(account.contains("OnlyResources.framework"), "{account}");
        good(&app);
        assert_eq!(fs::read(app.join("embedded.mobileprovision")).unwrap(), id.profile);
        assert!(!app.join("PlugIns/W.appex/embedded.mobileprovision").exists()); // an old one
        let profile = rsign::sign::profile_plist(&id.profile).unwrap();
        assert_eq!(verify::entitlements(&app.join("App")).as_ref(), profile.as_dictionary().unwrap()["Entitlements"].as_dictionary());
        assert!(fs::read(app.join("App")).unwrap().windows(7).any(|w| w == b"A&B <c>")); // in DER, where nothing is escaped
        // again, without the profile
        sign_folder(&app, &id.asset(), true).unwrap();
        good(&app);
        assert!(!app.join("embedded.mobileprovision").exists());
    }
}

/// Every kind of executable, with and without room for the signature.
#[test]
fn shapes_of_executables() {
    let id = rsa().asset();
    let mut shapes = Vec::new();
    for bits64 in [true, false] {
        for space in [None, Some(0), Some(100), Some(20_000), Some(40_000), Some(200_000)] {
            for (code, linkedit) in [(9000, 3000), (1, 1), (300_000, 0), (4096, 4096 - 16)] {
                for behind in [0, 5, 100_000] {
                    shapes.push(Slice { bits64, space, code, linkedit, behind, ..Slice::default() });
                }
            }
        }
    }
    let t = Tmp::new();
    shapes.par_iter().enumerate().for_each(|(i, s)| {
        let (one, two) = (s.build(), Slice { execute: false, ..s.clone() }.build());
        for (kind, exe) in [("thin", one.clone()), ("fat, one slice", fat(std::slice::from_ref(&one))), ("fat", fat(&[one, two]))] {
            let app = t.path(&format!("{i}.app"));
            put(&app, "Info.plist", &info("a.b", "T"));
            put(&app, "T", &exe);
            put(&app, "F.framework/Info.plist", &info("a.b.f", "F"));
            put(&app, "F.framework/F", &exe);
            put(&app, "loose.dylib", &exe);
            for round in ["first", "again"] {
                sign_folder(&app, &id, false).unwrap_or_else(|e| panic!("{kind} {s:?}, {round}: {e}"));
                verify::verify(&app).unwrap_or_else(|e| panic!("{kind} {s:?}, {round}: {e}"));
            }
            fs::remove_dir_all(&app).unwrap();
        }
    });
}

#[test]
fn keeps_modes_and_leaves_no_files_behind() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    // read-only ones too: that is how some come out of an IPA
    let modes = [("App", 0o755), ("Frameworks/A.framework/A", 0o555), ("Frameworks/libloose.dylib", 0o444), ("embedded.mobileprovision", 0o444)];
    put(&app, modes[3].0, b"old");
    for (f, mode) in modes {
        fs::set_permissions(app.join(f), fs::Permissions::from_mode(mode)).unwrap();
    }
    assert!(rsign::dylib::inject(&app.join("Frameworks/libloose.dylib"), "@rpath/x.dylib", true));
    let names = |app: &Path| snapshot(app).into_iter().map(|e| e.0).filter(|p| !p.to_string_lossy().contains("_CodeSignature") && !p.ends_with("embedded.mobileprovision")).collect::<Vec<_>>();
    let before = names(&app);
    sign_folder(&app, &rsa().asset(), false).unwrap();
    assert_eq!(names(&app), before);
    good(&app);
    for (f, mode) in &modes[..3] {
        // the owner may write now; root always could, so nothing changes then
        assert_eq!(fs::metadata(app.join(f)).unwrap().permissions().mode() & 0o577, mode & 0o577);
    }
}

/// iOS wants the signature in __LINKEDIT, whatever the file says before it is signed.
#[test]
fn odd_executables() {
    let t = Tmp::new();
    let id = rsa().asset();
    let sign = |name: &str, exe: &[u8]| {
        put(&t.0, name, exe);
        let r = macho::draft(&t.path(name), &id, None, true).and_then(|d| d.sign([0; 32]));
        let now = fs::read(t.path(name)).unwrap();
        match &r {
            Ok(sums) => {
                verify::verify(&t.path(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(*sums, Some(hash::sums(&now)), "{name}");
            }
            Err(_) => assert!(now == exe, "{name}"),
        }
        r.is_ok()
    };
    let exe = Slice { space: Some(40_000), linkedit: 0, ..Slice::default() }.build();
    let link = exe.windows(10).position(|w| w == b"__LINKEDIT").unwrap() - 8;
    let set = |at: usize, v: u32| {
        let mut b = exe.clone();
        b[link + at..link + at + 4].copy_from_slice(&v.to_le_bytes());
        b
    };
    assert!(sign("as it should be", &exe));
    assert!(sign("__LINKEDIT too short for the signature", &set(48, 100)));
    assert!(sign("__LINKEDIT too long for the file", &set(48, 1_000_000)));
    assert!(sign("less memory than data", &set(32, 4096)));
    assert!(!sign("__LINKEDIT behind the signature", &set(40, 20_000)));
    assert!(!sign("no __LINKEDIT", &set(8, 0)));
    assert!(!sign("cut off before __LINKEDIT", &Slice::default().build()[..9000]));
    // two slices that are the same bytes, and one that is also the fat header
    let mut twice = fat(&[exe.clone(), exe.clone()]);
    let first = twice[16..20].to_vec();
    twice[36..40].copy_from_slice(&first);
    assert!(!sign("the same slice twice", &twice));
    assert!(sign("two slices", &fat(&[exe.clone(), exe])));
}

/// Mistakes that are found before anything is changed.
#[test]
fn nothing_changes_if_it_cannot_work() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let before = snapshot(&app);
    let id = rsa();
    let odd = |xml: &[u8]| Asset::load(&id.p12, PASSWORD, &id.profile, Some(xml.to_vec()));
    let refused = |asset: Asset, why: &str| {
        let e = sign_folder(&app, &asset, false).unwrap_err();
        assert!(e.contains(why), "{e}");
        assert_eq!(snapshot(&app), before);
    };
    refused(stranger().asset(), "issuer");
    refused(odd(b"not a plist").unwrap(), "entitlements");
    refused(odd(b"<plist version=\"1.0\"><array/></plist>").unwrap(), "entitlements");
    refused(odd(b"<plist version=\"1.0\"><dict><key>k</key><real>1.5</real></dict></plist>").unwrap(), "entitlements");
    assert!(Asset::load(&id.p12, "wrong", &id.profile, None).is_err());
    assert!(Asset::load(&id.p12, PASSWORD, b"no plist", None).is_err());
    assert!(Asset::load(&id.p12, PASSWORD, &stranger().profile, None).is_ok()); // the p12 has the certificate
    // the app itself
    for (file, data) in [("Info.plist", &b"broken"[..]), ("App", b"#!/bin/sh"), ("Info.plist", &info("a.b", "../App")), ("Info.plist", &info("a.b", "folder link"))] {
        let good = fs::read(app.join(file)).unwrap();
        fs::write(app.join(file), data).unwrap();
        let before = snapshot(&app);
        assert!(sign_folder(&app, &id.asset(), false).is_err());
        assert_eq!(snapshot(&app), before);
        fs::write(app.join(file), good).unwrap();
    }
}

#[test]
fn binary_entitlements_become_xml() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let id = rsa();
    let mut d = plist::Dictionary::new();
    d.insert("keychain-access-groups".into(), plist::Value::Array(vec!["TEAMID1234.x".into()]));
    let mut bin = Vec::new();
    plist::Value::Dictionary(d.clone()).to_writer_binary(&mut bin).unwrap();
    sign_folder(&app, &Asset::load(&id.p12, PASSWORD, &id.profile, Some(bin)).unwrap(), false).unwrap();
    good(&app);
    assert_eq!(verify::entitlements(&app.join("App")), Some(d));
    assert!(fs::read(app.join("App")).unwrap().windows(15).any(|w| w == b"<key>keychain-a"));
}

/// Code that can't be loaded is sealed like any other file. Damaged code too, but that is worth a
/// note, and so is an executable that the App Store has encrypted.
#[test]
fn files_that_are_not_signed() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    put(&app, "A.class", &[&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52][..], &[1; 6000]].concat());
    let mut object = Slice { linkedit: 0, ..Slice::dylib() }.build();
    object[12] = 1;
    put(&app, "a.o", &object);
    put(&app, "objects", &fat(&[object.clone(), object]));
    put(&app, "lib.a", &fat(&[b"!<arch>\n".repeat(1000), b"!<arch>\n".repeat(1000)]));
    let account = sign_folder(&app, &rsa().asset(), false).unwrap();
    good(&app);
    assert_eq!(account.split("; ").count(), 2, "{account}"); // OnlyResources.framework
    put(&app, "cut off", &Slice::dylib().build()[..5000]);
    put(&app, "cut off early", &Slice::dylib().build()[..900]);
    // the same fields, but for the number of the command
    let mut encrypted = Slice::default().build();
    let at = encrypted.windows(4).position(|w| w == [0xc, 0, 0, 0]).unwrap();
    encrypted[at] = 0x2c;
    put(&app, "PlugIns/W.appex/W", &encrypted);
    let account = sign_folder(&app, &rsa().asset(), false).unwrap();
    for told in ["not signed: cut off (", "not signed: cut off early (", "encrypted by the App Store: PlugIns/W.appex/W"] {
        assert!(account.contains(told), "{account}");
    }
    assert!(verify::verify(&app).unwrap_err().contains("cut off: not signed"));
    // something loads this one
    put(&app, "cut off.dylib", &Slice::dylib().build()[..900]);
    assert!(sign_folder(&app, &rsa().asset(), false).unwrap_err().contains("cut off.dylib"));
}

/// Whatever is on disk when signing is cut off, signing again repairs it.
#[test]
fn cut_off_and_signed_again() {
    let id = rsa().asset();
    let t = Tmp::new();
    for (i, slice) in [Slice::default(), Slice { space: Some(100), ..Slice::default() }, Slice { bits64: false, ..Slice::default() }].iter().enumerate() {
        let app = t.path(&format!("{i}.app"));
        sample_app(&app);
        let old = slice.build();
        put(&app, "App", &old);
        sign_folder(&app, &id, false).unwrap();
        let signed = fs::read(app.join("App")).unwrap();
        assert!(signed.len() > old.len());
        // the file has its new length and part of the signature, but still its old header
        for written in [old.len(), old.len() + 1000, signed.len()] {
            let mut half = signed[..written].to_vec();
            half[..700].copy_from_slice(&old[..700]);
            half.resize(signed.len(), 0);
            put(&app, "App", &half);
            // and next to a fat file is the one that was to replace it
            put(&app, "Frameworks/A.framework/.rsign-1-2", &old);
            sign_folder(&app, &id, false).unwrap();
            good(&app);
            assert!(!app.join("Frameworks/A.framework/.rsign-1-2").exists());
        }
    }
}

/// An app is somebody else's: it must not reach outside its folder.
#[test]
fn stays_in_the_app() {
    let id = rsa().asset();
    let t = Tmp::new();
    let outside = t.path("outside");
    put(&outside, "lib.dylib", &Slice::dylib().build());
    put(&outside, "Info.plist", &info("o.o", "lib.dylib"));
    let before = snapshot(&outside);
    let app = t.path("T.app");
    sample_app(&app);
    symlink("../../outside/lib.dylib", app.join("Frameworks/link.dylib")).unwrap();
    symlink("../../outside", app.join("Frameworks/L.framework")).unwrap();
    put(&app, "Frameworks/M.framework/Info.plist", &info("m.m", "M"));
    symlink("../../../outside/lib.dylib", app.join("Frameworks/M.framework/M")).unwrap();
    put(&app, "Frameworks/N.framework/Info.plist", &info("n.n", "../../../outside/lib.dylib"));
    symlink("../outside/embedded", app.join("embedded.mobileprovision")).unwrap();
    sign_folder(&app, &id, false).unwrap();
    good(&app);
    assert_eq!(snapshot(&outside), before);
    // a link where signatures go
    fs::remove_dir_all(app.join("_CodeSignature")).unwrap();
    symlink("../outside", app.join("_CodeSignature")).unwrap();
    assert!(sign_folder(&app, &id, false).is_err());
    assert_eq!(snapshot(&outside), before);
    // a pipe that nobody writes to: this must not wait for it
    let pipe = std::ffi::CString::new(t.path("pipe").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    fs::remove_file(app.join("Info.plist")).unwrap();
    symlink("../pipe", app.join("Info.plist")).unwrap();
    assert!(sign_folder(&app, &id, false).is_err());
    assert!(verify::verify(&app).is_err());
}

#[test]
fn bundles_nested_very_deep() {
    let t = Tmp::new();
    let app = t.path("T.app");
    let exe = Slice { code: 5000, linkedit: 16, ..Slice::default() }.build();
    let mut at = String::new();
    let depth = if cfg!(target_vendor = "apple") { 130 } else { 250 }; // paths can be 1024 bytes there, not 4096
    for _ in 0..depth {
        put(&app, &format!("{at}Info.plist"), &info("a.b", "T"));
        put(&app, &format!("{at}T"), &exe);
        at += "n.app/";
    }
    let account = sign_folder(&app, &rsa().asset(), false).unwrap();
    assert!(account.contains(&format!("{depth} bundles")), "{account}");
    good(&app);
}

#[test]
fn verify_notices_every_change() {
    let id = rsa().asset();
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    sign_folder(&app, &id, false).unwrap();
    good(&app);
    let bad = |file: &str, change: &dyn Fn(&mut Vec<u8>), why: &str| {
        let p = app.join(file);
        let old = fs::read(&p).ok();
        let mut new = old.clone().unwrap_or_default();
        change(&mut new);
        put(&app, file, &new);
        let e = verify::verify(&app).expect_err(file);
        assert!(e.contains(why), "{file}: {e}");
        match old {
            Some(d) => fs::write(&p, d).unwrap(),
            None => fs::remove_file(&p).unwrap(),
        }
        good(&app);
    };
    bad("big.bin", &|b| b[1000] ^= 1, "SHA");
    bad("new", &|b| b.push(1), "not sealed");
    bad("App", &|b| b[5000] ^= 1, "page 1 hash");
    bad("Info.plist", &|b| b.push(b' '), "slot -1");
    bad("Frameworks/A.framework/A", &|b| b[20000] ^= 1, "page");
    // the last byte of the CMS signature, and one of the hash of the CodeDirectory in it
    let exe = fs::read(app.join("App")).unwrap();
    let cms = exe.windows(4).rposition(|w| w == [0xfa, 0xde, 0x0b, 0x01]).unwrap();
    let end = cms + u32::from_be_bytes(exe[cms + 4..cms + 8].try_into().unwrap()) as usize;
    bad("App", &|b| b[end - 1] ^= 1, "CMS");
    bad("App", &|b| b[cms + 4..cms + 8].copy_from_slice(&[0, 0, 0, 8]), "ad hoc");
    let sequence = exe.windows(4).rposition(|w| w == [0x30, 0x2d, 0x06, 0x09]).unwrap();
    bad("App", &|b| b[sequence + 20] ^= 1, "CMS");
    // Xcode's lists have no SHA-1 where there is a SHA-256: then only the hash of the list is wrong here
    let list = fs::read_to_string(app.join("_CodeSignature/CodeResources")).unwrap();
    let (old, new) = list.split_once("<key>files2</key>").unwrap();
    let mut parts = new.split("\t\t\t<key>hash</key>\n\t\t\t<data>\n");
    let xcode = parts.next().unwrap().to_string() + &parts.map(|p| p.split_once("</data>\n").unwrap().1).collect::<String>();
    fs::write(app.join("_CodeSignature/CodeResources"), format!("{old}<key>files2</key>{xcode}")).unwrap();
    assert_eq!(verify::verify(&app).unwrap_err(), "App: special slot -3 wrong");
    fs::write(app.join("_CodeSignature/CodeResources"), list).unwrap();
    put(&app, "SC_Info/App.sinf", b"added by the App Store");
    good(&app);
    fs::remove_file(app.join("empty")).unwrap();
    assert!(verify::verify(&app).unwrap_err().contains("missing"));
}

/// The certificates above the signer's: those in the p12, or Apple's.
/// iOS refuses these without a word about the reason.
#[test]
fn useless_identities() {
    let t = Tmp::new();
    sample_app(&t.path("T.app"));
    let sign = |id: &Identity, change: &dyn Fn(&mut plist::Dictionary)| {
        let mut d = rsign::sign::profile_plist(&id.profile).unwrap().into_dictionary().unwrap();
        change(&mut d);
        let asset = rsign::sign::Asset::load(&id.p12, PASSWORD, &rsign::plists::write(&d.into()), None).unwrap();
        put(&t.0, "tool", &Slice::default().build());
        ["tool", "T.app"].map(|n| sign_folder(&t.path(n), &asset, false).unwrap().matches("iOS will refuse this: ").count())
    };
    let ends = |d: &mut plist::Dictionary, in_days: i64| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        d.insert("ExpirationDate".into(), plist::Value::Date((std::time::UNIX_EPOCH + std::time::Duration::from_secs((now + in_days * 86400) as u64)).into()));
    };
    assert_eq!(sign(rsa(), &|d| ends(d, 1)), [0, 0]);
    assert_eq!(sign(rsa(), &|d| ends(d, -1)), [1, 1]);
    assert_eq!(sign(rsa(), &|d| drop(d.remove("DeveloperCertificates"))), [1, 1]);
    assert_eq!(sign(rsa(), &|d| drop(d.insert("DeveloperCertificates".into(), plist::Value::Array(vec![plist::Value::Data(ec().asset().cert.to_der().unwrap())])))), [1, 1]);
    assert_eq!(sign(&expired(), &|d| ends(d, -1)), [2, 2]);
}

#[test]
fn certificate_chains() {
    let chain = |id: &Identity| {
        let name = |c: &X509| c.subject_name().entries_by_nid(Nid::COMMONNAME).next().unwrap().data().to_string().unwrap();
        id.asset().chain().unwrap().iter().map(name).collect::<Vec<_>>()
    };
    assert_eq!(chain(rsa()), ["Apple Worldwide Developer Relations Certification Authority", "Apple Root CA"]);
    let own = own_chain();
    assert_eq!(chain(&own), ["Own Issuer", "Own Root"]);
    let asset = own.asset();
    assert!(asset.cert.verify(&asset.chain().unwrap()[0].public_key().unwrap()).unwrap()); // not one that only has the name
    let t = Tmp::new();
    put(&t.0, "T", &Slice::default().build());
    sign_folder(&t.path("T"), &own.asset(), false).unwrap();
    verify::verify(&t.path("T")).unwrap();
    let has = |n: &str| fs::read(t.path("T")).unwrap().windows(n.len()).any(|w| w == n.as_bytes());
    assert!(has("Own Issuer") && has("Own Root") && !has("Unrelated") && !has("Apple Root CA"));
}

/// One CodeDirectory, and what it says about the kind of file.
#[test]
fn code_directories() {
    let (t, id) = (Tmp::new(), rsa());
    let allow = |v: &str| format!("<plist version=\"1.0\"><dict><key>get-task-allow</key>{v}<key>x</key><true/></dict></plist>").into_bytes();
    for (entitlements, exe, flags) in [(allow("<true/>"), Slice::default(), 0x11), (allow("<false/>"), Slice::default(), 1), (allow("<string>no</string>"), Slice::default(), 1), (allow("<true/>"), Slice::dylib(), 0)] {
        put(&t.0, "T", &exe.build());
        sign_folder(&t.path("T"), &Asset::load(&id.p12, PASSWORD, &id.profile, Some(entitlements)).unwrap(), false).unwrap();
        verify::verify(&t.path("T")).unwrap();
        let file = fs::read(t.path("T")).unwrap();
        let found: Vec<_> = file.windows(4).enumerate().filter(|w| w.1 == [0xfa, 0xde, 0x0c, 0x02]).map(|w| w.0).collect();
        assert_eq!(found.len(), 1);
        let d = &file[found[0]..];
        assert_eq!(d[36..40], [32, 2, 0, 12]); // SHA-256, pages of 4096 bytes
        assert_eq!(u64::from_be_bytes(d[80..88].try_into().unwrap()), flags);
    }
}

#[test]
fn copies_differ_only_by_time() {
    let t = Tmp::new();
    let (a, b) = (t.path("a/T.app"), t.path("b/T.app"));
    for app in [&a, &b] {
        sample_app(app);
        sign_folder(app, &ec().asset(), false).unwrap(); // never the same signature twice
    }
    assert!(verify::compare(&a, &b).unwrap().contains("differ only by the time"));
    fs::write(b.join("empty"), b"x").unwrap();
    assert!(verify::compare(&a, &b).unwrap_err().contains("empty"));
}
