//! The command line tool.

mod common;

use common::*;
use rsign::{pack, verify};
use std::{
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
    // two values in no order: level 9 works on them for seconds
    let mut bits = vec![0; 8 << 20];
    openssl::rand::rand_bytes(&mut bits).unwrap();
    bits.iter_mut().for_each(|b| *b &= 1);
    put(&t.0, "T.app/bits", &bits);
    pack::write(&t.path("T.app"), &t.path("in.ipa"), 0, None, None).unwrap();
    put(&t.0, "c.p12", &rsa().p12);
    put(&t.0, "prov", &rsa().profile);
    fs::create_dir(t.path("work")).unwrap();
    let unpacked = || fs::read_dir(t.path("work")).unwrap().next().is_some();
    let writing = || fs::read_dir(&t.0).unwrap().any(|e| e.unwrap().file_name().to_str().unwrap().starts_with(".rsign-"));
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rsign")).current_dir(&t.0).env("TMPDIR", t.path("work")).args(["-k", "c.p12", "-p", PASSWORD, "-m", "prov", "-z", "9", "-o", "out.ipa", "in.ipa"]).spawn().unwrap();
        // the first time there is such a file, it only shows that there can be one
        while !(unpacked() && writing()) {
            assert!(child.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(5));
        }
        unsafe { libc::kill(child.id() as i32, signal) };
        assert_eq!(child.wait().unwrap().signal(), Some(signal));
        assert!(!unpacked() && !writing() && !t.path("out.ipa").exists());
    }
}

/// Nothing is lost by a mistake, and it is told what it was.
#[test]
fn mistakes() {
    let t = Tmp::new();
    sample_app(&t.path("T.app"));
    put(&t.0, "c.p12", &rsa().p12);
    put(&t.0, "prov", &rsa().profile);
    put(&t.0, "tool", &Slice::default().build());
    put(&t.0, "page.ipa", b"<!DOCTYPE html><html>Not found");
    let p = |s: &str| t.path(s).to_str().unwrap().to_string();
    let sign = |more: &[&str]| {
        let more: Vec<String> = more.iter().map(|a| if a.contains(['.', '/']) || *a == "tool" { p(a) } else { a.to_string() }).collect();
        rsign(&[&["-k", &p("c.p12"), "-m", &p("prov")], &more.iter().map(String::as_str).collect::<Vec<_>>()[..]].concat())
    };
    // the input has the name that an unfinished archive once had
    pack::write(&t.path("T.app"), &t.path("out.ipa.part"), 1, None, None).unwrap();
    sign(&["-o", "out.ipa", "out.ipa.part"]).unwrap();
    assert!(t.path("out.ipa.part").exists() && rsign(&["verify", &p("out.ipa")]).is_ok());
    // found before the app is changed
    let (before, long) = (snapshot(&t.0), "x".repeat(252) + ".ipa");
    for (args, why) in [
        (&["-E", "-o", "nowhere/x.ipa", "T.app"][..], "No such file"),
        (&["-E", "-o", "nowhere/", "T.app"], "not a file name"),
        (&["-E", "-o", "nowhere/.", "T.app"], "not a file name"),
        (&["-E", "-o", "", "T.app"], "not a file name"),
        (&["-E", "-o", &long, "T.app"], "too long"),
        (&["-E", "-o", "tool/x.ipa", "T.app"], "Not a directory"),
        (&["-E", "-o", "T.app/x.ipa", "T.app"], "in the app"),
        (&["-E", "-o", "T.app", "out.ipa"], "not a regular file"),
        (&["-E", "-n", "-R", "T.app"], "-n needs a value"),
        (&["-E", "page.ipa"], "not an IPA"),
        (&["-E"], "what to sign"),
        (&["T.app", "out.ipa"], "unknown option"),
    ] {
        let e = sign(args).unwrap_err();
        assert!(e.contains(why), "{args:?}: {e}");
        assert!(snapshot(&t.0) == before, "{args:?}");
    }
    // the password doesn't get into the error, and with it into a log
    let e = rsign(&[&p("T.app"), "-k", "-p", "secret", "-m", &p("prov")]).unwrap_err();
    assert!(e.contains("-k needs a value") && !e.contains("secret"), "{e}");
    assert!(rsign(&["-k", &p("c.p12"), "-p", "-R", "-m", &p("prov"), &p("tool")]).unwrap_err().contains("wrong password"));
    assert!(rsign(&["-m", &p("prov"), &p("tool")]).unwrap_err().contains("-k CERT.p12 is missing"));
    assert!(rsign(&["-k", &p("c.p12"), &p("tool")]).unwrap_err().contains("-m PROFILE"));
    for command in [&["list"][..], &["entitlements"], &["inject", "x"], &["remove", "x"], &["change", "x", "y"]] {
        assert!(rsign(&[&command[..1], &[&p("nothing")], &command[1..]].concat()).unwrap_err().contains("No such file"), "{command:?}");
    }
    assert!(rsign(&["remove", &p("tool"), "libSystem.B.dylib"]).unwrap_err().contains("doesn't load libSystem.B.dylib"));
    assert!(snapshot(&t.0) == before);
    // a link out of the app is left out when unpacking, and that is why the app isn't right
    std::os::unix::fs::symlink(t.path("c.p12"), t.path("T.app/out")).unwrap();
    sign(&["-o", "link.ipa", "T.app"]).unwrap();
    let e = rsign(&["verify", &p("link.ipa")]).unwrap_err();
    assert!(e.contains("out: missing") && e.contains("left out"), "{e}");
    // or it isn't sealed
    fs::remove_file(t.path("T.app/out")).unwrap();
    sign(&["T.app"]).unwrap();
    std::os::unix::fs::symlink(t.path("c.p12"), t.path("T.app/out")).unwrap();
    rsign(&["ipa", &p("T.app"), &p("link.ipa"), "1"]).unwrap();
    let e = rsign(&["verify", &p("link.ipa")]).unwrap_err();
    assert!(e.contains("left out: Payload/T.app/out") && !e.contains("missing"), "{e}");
    // one next to the app doesn't matter
    fs::remove_file(t.path("T.app/out")).unwrap();
    let inside = snapshot(&t.path("T.app")).into_iter().filter(|(_, what)| what != b"folder").map(|(rel, what)| {
        let name = format!("Payload/T.app/{}", rel.display());
        what.strip_prefix(b"link ").map_or_else(|| Entry::stored(&name, &what), |to| Entry::link(&name, std::str::from_utf8(to).unwrap()))
    });
    let beside = [Entry::stored("SwiftSupport/a/x", b"x"), Entry::stored("SwiftSupport/b", b"x"), Entry::link("SwiftSupport/link", "a/../b")];
    put(&t.0, "more.ipa", &zip(&inside.chain(beside).collect::<Vec<_>>()));
    rsign(&["verify", &p("more.ipa")]).unwrap();
    // the folder that we are in is an app with a name
    let here = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_rsign")).current_dir(t.path("T.app")).args(["-k", "../c.p12", "-p", PASSWORD, "-m", "../prov"]).args(args).output().unwrap();
    assert!(here(&["-o", "../here.ipa", "."]).status.success());
    rsign(&["matches", &p("here.ipa"), &p("T.app")]).unwrap();
    // found before the extensions are gone
    if fs::create_dir(t.path("T.app").join(std::ffi::OsStr::from_bytes(b"\xff"))).is_ok() { // not on Apple's file systems
        assert!(String::from_utf8_lossy(&here(&["-E", "-o", "../here.ipa", "."]).stderr).contains("not UTF-8"));
        assert!(t.path("T.app/PlugIns").exists());
    }
    // nobody reads the errors, or the time it took
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsign")).arg("--version").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    drop(child.stderr.take());
    assert!(child.wait().unwrap().success());
}

/// A full disk while the app is changed: the old Info.plist must still be there, as without one the app
/// can't be signed again.
#[test]
fn no_room_on_the_disk() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    let big = String::from_utf8(info("kr.test.app", "App")).unwrap().replace("<dict>", &format!("<dict><key>k</key><string>{}</string>", "x".repeat(5000)));
    put(&app, "Info.plist", big.as_bytes());
    put(&t.0, "c.p12", &rsa().p12);
    put(&t.0, "prov", &rsa().profile);
    let before = snapshot(&app);
    let limited = ["-c", "trap '' XFSZ; ulimit -f 4; exec \"$@\"", "sh", env!("CARGO_BIN_EXE_rsign"), "-k", "c.p12", "-p", PASSWORD, "-m", "prov", "-n", "New", "T.app"];
    let out = Command::new("sh").args(limited).current_dir(&t.0).output().unwrap();
    let e = String::from_utf8(out.stderr).unwrap();
    assert!(e.contains("Info.plist: ") && !out.status.success(), "{e}");
    let after = snapshot(&app);
    assert_eq!(after.len(), before.len());
    assert!(after.iter().zip(&before).all(|(a, b)| a == b || a.0.ends_with("InfoPlist.strings")));
}

/// Old p12 files need a module of OpenSSL that isn't installed everywhere. That isn't the password's fault.
#[test]
fn old_encryption() {
    use openssl::{nid::Nid, pkcs12::Pkcs12, provider::Provider};
    let t = Tmp::new();
    let id = rsa().asset();
    let _old = Provider::try_load(None, "legacy", true);
    let p12 = |password| Pkcs12::builder().pkey(&id.key).cert(&id.cert).cert_algorithm(Nid::PBE_WITHSHA1AND40BITRC2_CBC).key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC).build2(password);
    let (Ok(with), Ok(without)) = (p12(PASSWORD), p12("")) else { return eprintln!("no legacy module here either") };
    put(&t.0, "old.p12", &with.to_der().unwrap());
    put(&t.0, "prov", &rsa().profile);
    put(&t.0, "tool", &Slice::default().build());
    let sign = |modules: Option<&str>, password| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rsign"));
        if let Some(folder) = modules {
            c.env("OPENSSL_MODULES", folder);
        }
        let out = c.current_dir(&t.0).args(["-k", "old.p12", "-p", password, "-m", "prov", "tool"]).output().unwrap();
        String::from_utf8(out.stderr).unwrap()
    };
    assert!(sign(None, PASSWORD).ends_with(" s\n") && sign(None, "wrong").contains("wrong password"));
    assert!(sign(Some("/none"), PASSWORD).contains("\"legacy\" module"), "{}", sign(Some("/none"), PASSWORD));
    // without a password, whatever was typed
    put(&t.0, "old.p12", &without.to_der().unwrap());
    assert!(sign(None, "typed").ends_with(" s\n") && sign(Some("/none"), "typed").contains("\"legacy\" module"));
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
        assert!(rsign(&[&p("tool"), "-k", &p(name), "-m", &p("prov"), "-o", &p("x.ipa")]).is_err());
        assert!(fs::read(p("tool")).unwrap() == Slice::default().build());
        rsign(&[&p("tool"), "-k", &p(name), "-m", &p("prov")]).unwrap_or_else(|e| panic!("{name}: {e}"));
        verify::verify(Path::new(&p("tool"))).unwrap();
        assert!(rsign(&["entitlements", &p("tool")]).unwrap().contains(TEAM));
        assert!(rsign(&["-k", &p(name), "-m", &p("prov"), &p("prov")]).is_err());
    }
}
