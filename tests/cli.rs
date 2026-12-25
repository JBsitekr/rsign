//! The command line tool.

mod common;

use common::*;
use rsign::{pack, verify};
use std::{
    ffi::CString,
    fs,
    os::unix::{ffi::OsStrExt, process::ExitStatusExt},
    path::Path,
    process::Command,
    time::Duration,
};

fn rsign(args: &[&str]) -> Result<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_rsign")).args(args).env("RSIGN_PASSWORD", PASSWORD).output().unwrap();
    if out.status.success() { Ok(String::from_utf8(out.stdout).unwrap().trim_end().into()) } else { Err(String::from_utf8(out.stderr).unwrap()) }
}

#[test]
fn from_ipa_to_ipa() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    pack::write(&app, &t.path("in.ipa"), 1, None, None).unwrap();
    fs::write(t.path("c.p12"), &rsa().p12).unwrap();
    fs::write(t.path("prov"), &rsa().profile).unwrap();
    let p = |s: &str| t.path(s).to_str().unwrap().to_string();
    let (p12, prov, ipa, out) = (p("c.p12"), p("prov"), p("in.ipa"), p("out.ipa"));
    let account = rsign(&["-k", &p12, "-m", &prov, "-o", &out, "-z", "0", &ipa]).unwrap();
    assert!(account.starts_with("folders") && account.contains("4 bundles"), "{account}");
    rsign(&["extract", &out, &p("out")]).unwrap();
    for signed in [&out, &p("out/Payload/T.app")] {
        assert!(rsign(&["verify", signed]).unwrap().contains("all right"));
    }
    assert!(rsign(&["verify", &ipa]).is_err());
    assert!(rsign(&["--help"]).unwrap().contains("rsign verify") && rsign(&["--version"]).unwrap().starts_with("rsign 0."));
    rsign(&["matches", &out, &p("out/Payload/T.app")]).unwrap();
    assert!(rsign(&["matches", &ipa, &p("out/Payload/T.app")]).is_err());
    // the folder in place, and the IPA from it
    rsign(&["-k", &p12, "-p", PASSWORD, "-m", &prov, "-R", "-o", &out, &p("T.app")]).unwrap();
    rsign(&["matches", &out, &p("T.app")]).unwrap();
    assert!(!app.join("embedded.mobileprovision").exists());
    let list = rsign(&["list", &p("T.app/App")]).unwrap();
    assert_eq!(list, "/usr/lib/libSystem.B.dylib");
    // changed on the way
    put(&t.0, "x.dylib", &Slice::dylib().build());
    put(&t.0, "icon.png", b"\x89PNG\r\n\x1a\n");
    let (second, dylib) = (p("second.ipa"), p("x.dylib"));
    let change = |more: &[&str]| rsign(&[&["-k", &p12, "-m", &prov, "-o", &second], more].concat());
    for bad in [&["-b", "a b", &ipa][..], &["-l", &prov, &ipa], &["-D", "x.dylib", &ipa], &["-b"]] {
        assert!(change(bad).is_err() && !t.path("second.ipa").exists(), "{bad:?}");
    }
    change(&["-b", "com.second", "-n", "Second", "-r", "2", "-M", "15.0", "-I", &p("icon.png"), "-l", &dylib, "-w", "-P", "-S", "-U", "-W", &ipa]).unwrap();
    rsign(&["verify", &second]).unwrap();
    rsign(&["extract", &second, &p("second")]).unwrap();
    let info = fs::read_to_string(t.path("second/Payload/T.app/Info.plist")).unwrap();
    for text in ["<string>com.second<", "<string>Second<", "<string>2<", "<string>15.0<", "<string>AppIcon60x60<", "UIFileSharingEnabled"] {
        assert!(info.contains(text), "{text}");
    }
    assert!(rsign(&["list", &p("second/Payload/T.app/PlugIns/W.appex/W")]).unwrap().ends_with("/../../x.dylib"));
    change(&["-D", "x.dylib", "-E", &second]).unwrap(); // in the place of the one it comes from
    rsign(&["extract", &second, &p("third")]).unwrap();
    assert!(!t.path("third/Payload/T.app/PlugIns").exists() && !t.path("third/Payload/T.app/x.dylib").exists());
    // nothing is left in the temporary folder, and mistakes are errors
    for bad in [&["-k", &p12, "-m", &prov, &ipa][..], &["-k", &p12, "-m", &prov, "nothing.app"], &["-k", &p12], &["-x", "y"], &["-k"], &[], &["T.app"], &["verify"], &["-k", &p12, "-p", "wrong", "-m", &prov, &p("T.app")], &["-k", &p12, "-m", &prov, "-o", &out, "-z", "x", &ipa], &["-k", &p12, "-m", &prov, "-o", &out, "-z", "10", &ipa], &["ipa", &p("T.app"), &out, "10"]] {
        assert!(rsign(bad).is_err(), "{bad:?}");
    }
    let odd = Command::new(env!("CARGO_BIN_EXE_rsign")).args(["verify".as_ref(), std::ffi::OsStr::from_bytes(b"\xff.app")]).output().unwrap();
    assert!(String::from_utf8(odd.stderr).unwrap().contains("not UTF-8") && odd.status.code() == Some(1));
}

/// Ctrl+C and time limits leave nothing behind.
#[test]
fn stopped_on_the_way() {
    let t = Tmp::new();
    sample_app(&t.path("T.app"));
    pack::write(&t.path("T.app"), &t.path("in.ipa"), 0, None, None).unwrap();
    put(&t.0, "c.p12", &rsa().p12);
    put(&t.0, "prov", &rsa().profile);
    fs::create_dir(t.path("work")).unwrap();
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // it waits there until somebody reads, which nobody does
        let part = t.path("out.ipa.part");
        assert_eq!(unsafe { libc::mkfifo(CString::new(part.as_os_str().as_bytes()).unwrap().as_ptr(), 0o600) }, 0);
        let mut child = Command::new(env!("CARGO_BIN_EXE_rsign")).current_dir(&t.0).env("TMPDIR", t.path("work")).args(["-k", "c.p12", "-p", PASSWORD, "-m", "prov", "-o", "out.ipa", "in.ipa"]).spawn().unwrap();
        let signed = || fs::read_dir(t.path("work")).unwrap().flatten().any(|d| d.path().join("Payload/T.app/_CodeSignature/CodeResources").exists());
        while !signed() {
            assert!(child.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(5));
        }
        unsafe { libc::kill(child.id() as i32, signal) };
        assert_eq!(child.wait().unwrap().signal(), Some(signal));
        assert!(fs::read_dir(t.path("work")).unwrap().next().is_none() && fs::symlink_metadata(&part).is_err());
    }
}

/// A single file, with the key alone.
#[test]
fn one_file() {
    let t = Tmp::new();
    let id = ec();
    let key = rsign::sign::Asset::load(&id.p12, PASSWORD, &id.profile, None).unwrap().key;
    fs::write(t.path("prov"), &id.profile).unwrap();
    let locked = key.private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_256_cbc(), PASSWORD.as_bytes()).unwrap();
    for (name, data) in [("pem", key.private_key_to_pem_pkcs8().unwrap()), ("locked", locked), ("der", key.private_key_to_der().unwrap())] {
        put(&t.0, name, &data);
        put(&t.0, "tool", &Slice::default().build());
        let p = |s: &str| t.path(s).to_str().unwrap().to_string();
        rsign(&["-k", &p(name), "-m", &p("prov"), &p("tool")]).unwrap_or_else(|e| panic!("{name}: {e}"));
        verify::verify(Path::new(&p("tool"))).unwrap();
        assert!(rsign(&["entitlements", &p("tool")]).unwrap().contains(TEAM));
        assert!(rsign(&["-k", &p(name), "-m", &p("prov"), &p("prov")]).is_err());
    }
}
