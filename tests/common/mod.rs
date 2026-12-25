//! Made-up signing identities, Mach-O files, apps and zips. Also used by the fuzz targets.
#![allow(dead_code)]

use foreign_types::ForeignType;
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    rsa::Rsa,
    stack::Stack,
    x509::{extension::BasicConstraints, X509NameBuilder, X509},
};
use plist::{Dictionary, Value};
use rsign::{plists, sign::Asset};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, Ordering},
        OnceLock,
    },
};

pub const TEAM: &str = "TEAMID1234";
pub const PASSWORD: &str = "test";

/// A fresh folder, deleted when dropped.
pub struct Tmp(pub PathBuf);

impl Tmp {
    pub fn new() -> Tmp {
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!("rsign-t-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// MARK: Identity

pub struct Identity {
    pub p12: Vec<u8>,
    pub profile: Vec<u8>,
}

/// Where the made-up certificates say to ask whether they are revoked.
pub const OCSP: &str = "http://ocsp.test/x";

/// A certificate for `key` in the name of `subject`, issued by `issuer` with `signer`. It can
/// issue others (`ca`), or sign apps.
fn certificate(key: &PKey<Private>, subject: &[(&str, &str)], issuer: &[(&str, &str)], signer: &PKey<Private>, ca: bool) -> X509 {
    certificate_until(&Asn1Time::days_from_now(30).unwrap(), key, subject, issuer, signer, ca)
}

fn certificate_until(end: &Asn1Time, key: &PKey<Private>, subject: &[(&str, &str)], issuer: &[(&str, &str)], signer: &PKey<Private>, ca: bool) -> X509 {
    let name = |parts: &[(&str, &str)]| {
        let mut n = X509NameBuilder::new().unwrap();
        parts.iter().for_each(|(k, v)| n.append_entry_by_text(k, v).unwrap());
        n.build()
    };
    let mut c = X509::builder().unwrap();
    c.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::ONE, false).unwrap();
    c.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
    c.set_subject_name(&name(subject)).unwrap();
    c.set_issuer_name(&name(issuer)).unwrap();
    c.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    c.set_not_after(end).unwrap();
    c.set_pubkey(key).unwrap();
    #[allow(deprecated)]
    let extension = if ca { BasicConstraints::new().critical().ca().build() } else { openssl::x509::X509Extension::new_nid(None, Some(&c.x509v3_context(None, None)), Nid::INFO_ACCESS, &format!("OCSP;URI:{OCSP}")) };
    c.append_extension(extension.unwrap()).unwrap();
    c.sign(signer, MessageDigest::sha256()).unwrap();
    c.build()
}

fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn ec_key() -> PKey<Private> {
    PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap()).unwrap()
}

/// A certificate in the name of `issuer`, signed with `signer`, and a profile for it. The p12 has
/// `others` too.
fn identity(key: PKey<Private>, issuer: &[(&str, &str)], signer: &PKey<Private>, others: Vec<X509>) -> Identity {
    with_certificate(&key, &certificate(&key, &[("CN", "Apple Development: Test (AAAAAAAAAA)"), ("OU", TEAM)], issuer, signer, false), others)
}

fn with_certificate(key: &PKey<Private>, cert: &X509, others: Vec<X509>) -> Identity {
    let mut ca = Stack::new().unwrap();
    others.into_iter().for_each(|c| ca.push(c).unwrap());
    let p12 = Pkcs12::builder().pkey(key).cert(cert).ca(ca).build2(PASSWORD).unwrap().to_der().unwrap();
    let mut ent = Dictionary::new();
    ent.insert("application-identifier".into(), format!("{TEAM}.*").into());
    ent.insert("get-task-allow".into(), true.into());
    ent.insert("com.apple.developer.default-data-protection".into(), "NSFileProtectionComplete".into());
    ent.insert("test.text".into(), "A&B <c>".into());
    ent.insert("keychain-access-groups".into(), Value::Array(vec![format!("{TEAM}.*").into()]));
    let mut d = Dictionary::new();
    d.insert("TeamIdentifier".into(), Value::Array(vec![TEAM.into()]));
    d.insert("DeveloperCertificates".into(), Value::Array(vec![Value::Data(cert.to_der().unwrap())]));
    d.insert("Entitlements".into(), ent.into());
    // a real profile is a CMS message around the plist
    Identity { p12, profile: [b"0\x82\x01", &plists::write(&d.into())[..], b"\x00\x01"].concat() }
}

/// One whose certificate has expired.
pub fn expired() -> Identity {
    let key = rsa_key();
    let cert = certificate_until(&Asn1Time::from_unix(1).unwrap(), &key, &[("CN", "Apple Development: Test (AAAAAAAAAA)"), ("OU", TEAM)], APPLE, &key, false);
    with_certificate(&key, &cert, vec![])
}

pub const APPLE: &[(&str, &str)] = &[("CN", "Apple Worldwide Developer Relations Certification Authority"), ("OU", "G3"), ("O", "Apple Inc."), ("C", "US")];

/// The certificate claims to come from Apple's intermediate, which is all the engine looks at.
pub fn rsa() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| identity(rsa_key(), APPLE, &rsa_key(), vec![]))
}

pub fn ec() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| identity(ec_key(), APPLE, &rsa_key(), vec![]))
}

pub fn stranger() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| identity(rsa_key(), &[("CN", "Somebody Else")], &rsa_key(), vec![]))
}

/// The p12 has the certificates above the signer's, one that has nothing to do with it, and two
/// that only have the name of its issuer.
pub fn own_chain() -> Identity {
    let (key, other, root) = (ec_key(), ec_key(), [("CN", "Own Root")]);
    let ca = |name: &str, key| certificate(key, &[("CN", name)], &root, key, true);
    let others = vec![ca("Own Root", &key), ca("Unrelated", &key), ca("Own Issuer", &other), ca("Own Issuer", &key), ca("Own Issuer", &other)];
    identity(ec_key(), &[("CN", "Own Issuer")], &key, others)
}

impl Identity {
    pub fn asset(&self) -> Asset {
        Asset::load(&self.p12, PASSWORD, &self.profile, None).unwrap()
    }
}

// MARK: OCSP

mod ffi {
    use openssl_sys::*;
    use std::ffi::{c_int, c_ulong, c_void};
    // not in openssl-sys, as only a server needs them
    extern "C" {
        pub fn OCSP_basic_add1_status(r: *mut OCSP_BASICRESP, id: *mut OCSP_CERTID, status: c_int, reason: c_int, revoked: *mut ASN1_TIME, this: *mut ASN1_TIME, next: *mut ASN1_TIME) -> *mut c_void;
        pub fn OCSP_basic_sign(r: *mut OCSP_BASICRESP, signer: *mut X509, key: *mut EVP_PKEY, digest: *const EVP_MD, certs: *mut stack_st_X509, flags: c_ulong) -> c_int;
    }
}

/// An issuer that answers whether the certificate it issued is revoked. One key for everything.
#[derive(Clone)]
pub struct Responder {
    key: PKey<Private>,
    root: X509,
    issuer: X509,
    cert: X509,
}

impl Responder {
    pub fn new() -> Responder {
        let key = ec_key();
        let make = |name, by, ca| certificate(&key, &[("CN", name)], &[("CN", by)], &key, ca);
        Responder { root: make("Root", "Root", true), issuer: make("Issuer", "Root", true), cert: make("Leaf", "Issuer", false), key }
    }

    /// The same issuer, for another certificate.
    pub fn sibling(&self) -> Responder {
        Responder { cert: Responder::new().cert, ..self.clone() }
    }

    /// The certificate to sign with, and those above it along with it.
    pub fn identity(&self) -> Identity {
        with_certificate(&self.key, &self.cert, vec![self.issuer.clone(), self.root.clone()])
    }

    pub fn check(&self) -> rsign::ocsp::Check {
        rsign::ocsp::for_cert(&self.cert, vec![self.issuer.clone()], vec![self.root.clone()]).unwrap()
    }

    /// A signed answer about the certificate of `of`: 0 good, 1 revoked, 2 unknown. It holds from
    /// `from` until `to`, in seconds from now.
    pub fn reply(&self, of: &Responder, status: i32, from: i64, to: i64) -> Vec<u8> {
        use openssl::ocsp::{OcspBasicResponse, OcspCertId, OcspResponse, OcspResponseStatus};
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let time = |s: i64| Asn1Time::from_unix(now + s).unwrap();
        let id = OcspCertId::from_cert(MessageDigest::sha1(), &of.cert, &of.issuer).unwrap();
        let basic = unsafe {
            let b = OcspBasicResponse::from_ptr(openssl_sys::OCSP_BASICRESP_new());
            let (revoked, this, next) = (time(-1000), time(from), time(to));
            assert!(!ffi::OCSP_basic_add1_status(b.as_ptr(), id.as_ptr(), status, 0, revoked.as_ptr(), this.as_ptr(), next.as_ptr()).is_null());
            assert_eq!(ffi::OCSP_basic_sign(b.as_ptr(), self.issuer.as_ptr(), self.key.as_ptr(), MessageDigest::sha256().as_ptr(), std::ptr::null_mut(), 0), 1);
            b
        };
        OcspResponse::create(OcspResponseStatus::SUCCESSFUL, Some(&basic)).unwrap().to_der().unwrap()
    }
}

// MARK: Mach-O

/// One slice of a made-up Mach-O file.
#[derive(Clone, Debug)]
pub struct Slice {
    pub bits64: bool,
    pub execute: bool,
    /// Bytes between the load commands and the first section
    pub free: usize,
    pub code: usize,
    pub linkedit: usize,
    /// Room for a signature; None: no command for one
    pub space: Option<usize>,
    /// Bytes behind __LINKEDIT, which should be the end
    pub behind: usize,
    pub dylibs: Vec<String>,
    /// An Info.plist in a section of its own
    pub info: Vec<u8>,
}

impl Default for Slice {
    fn default() -> Slice {
        Slice { bits64: true, execute: true, free: 500, code: 9000, linkedit: 3000, space: None, behind: 0, dylibs: vec!["/usr/lib/libSystem.B.dylib".into()], info: vec![] }
    }
}

impl Slice {
    pub fn dylib() -> Slice {
        Slice { execute: false, ..Slice::default() }
    }

    pub fn build(&self) -> Vec<u8> {
        let word = |b: &mut Vec<u8>, v: usize| if self.bits64 { b.extend((v as u64).to_le_bytes()) } else { b.extend((v as u32).to_le_bytes()) };
        let int = |b: &mut Vec<u8>, v: u32| b.extend(v.to_le_bytes());
        let name = |b: &mut Vec<u8>, s: &str| b.extend(s.bytes().chain(std::iter::repeat(0)).take(16));
        let (header, segment, section, cmd) = if self.bits64 { (32, 72, 80, 0x19) } else { (28, 56, 68, 1) };
        let sections = 1 + !self.info.is_empty() as usize;
        let dylib = |d: &String| (24 + d.len()) / 8 * 8 + 8;
        let commands = 2 * segment + sections * section + self.dylibs.iter().map(dylib).sum::<usize>() + if self.space.is_some() { 16 } else { 0 };
        let text = header + commands + self.free;
        let info_at = text + self.code;
        let link_at = (info_at + self.info.len()).next_multiple_of(4096);
        let sign_at = if self.space.is_some() { (link_at + self.linkedit).next_multiple_of(16) } else { link_at + self.linkedit };
        let end = sign_at + self.space.unwrap_or(0);

        let mut b = Vec::new();
        for v in [if self.bits64 { 0xfeedfacf } else { 0xfeedface }, if self.bits64 { 0x0100_000c } else { 12 }, 0, if self.execute { 2 } else { 6 }] {
            int(&mut b, v);
        }
        for v in [2 + self.dylibs.len() + self.space.is_some() as usize, commands, 0].iter().chain(if self.bits64 { &[0usize][..] } else { &[] }) {
            int(&mut b, *v as u32);
        }
        for (seg, n, at, size) in [("__TEXT", sections, 0, link_at), ("__LINKEDIT", 0, link_at, end - link_at)] {
            int(&mut b, cmd);
            int(&mut b, (segment + n * section) as u32);
            name(&mut b, seg);
            for v in [0x10000 + at, size.next_multiple_of(4096), at, size] {
                word(&mut b, v);
            }
            for v in [5, 5, n as u32, 0] {
                int(&mut b, v);
            }
            for (sect, at, size) in [("__text", text, self.code), ("__info_plist", info_at, self.info.len())].into_iter().take(n) {
                name(&mut b, sect);
                name(&mut b, seg);
                word(&mut b, 0x10000 + at);
                word(&mut b, size);
                for v in [at as u32, 2, 0, 0, 0, 0, 0].iter().chain(if self.bits64 { &[0u32][..] } else { &[] }) {
                    int(&mut b, *v);
                }
            }
        }
        for d in &self.dylibs {
            for v in [0xc, dylib(d) as u32, 24, 2, 0x10000, 0x10000] {
                int(&mut b, v);
            }
            b.extend(d.bytes().chain(std::iter::repeat(0)).take(dylib(d) - 24));
        }
        if let Some(space) = self.space {
            for v in [0x1d, 16, sign_at as u32, space as u32] {
                int(&mut b, v);
            }
        }
        assert_eq!(b.len(), header + commands);
        b.resize(text, 0);
        b.extend((0..self.code).map(|i| (i * 7 % 253) as u8 | 1));
        b.extend(&self.info);
        b.resize(link_at, 0);
        b.extend((0..self.linkedit).map(|i| (i % 251) as u8));
        b.resize(end, 0);
        b.resize(end + self.behind, 0x55);
        b
    }
}

/// A fat file of these slices at 16K steps.
pub fn fat(slices: &[Vec<u8>]) -> Vec<u8> {
    let mut b = [0xcafe_babeu32, slices.len() as u32].map(u32::to_be_bytes).concat();
    let mut at = 16384usize;
    for (i, s) in slices.iter().enumerate() {
        b.extend([0x0100_000c, i as u32, at as u32, s.len() as u32, 14].map(u32::to_be_bytes).concat());
        at = (at + s.len()).next_multiple_of(16384);
    }
    for s in slices {
        b.resize(b.len().next_multiple_of(16384), 0);
        b.extend(s);
    }
    b
}

// MARK: Apps

pub fn info(id: &str, exe: &str) -> Vec<u8> {
    let mut d = Dictionary::new();
    d.insert("CFBundleIdentifier".into(), id.into());
    d.insert("CFBundleExecutable".into(), exe.into());
    plists::write(&d.into())
}

pub fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// A small app with a bit of everything: nested bundles two deep, a loose dylib, resources, links, odd names.
pub fn sample_app(at: &Path) {
    put(at, "Info.plist", &info("kr.test.app", "App"));
    put(at, "App", &Slice::default().build());
    put(at, "PkgInfo", b"APPL????");
    put(at, "ko.lproj/InfoPlist.strings", "\"CFBundleDisplayName\" = \"앱\";".as_bytes());
    put(at, "ko.lproj/locversion.plist", b"x");
    put(at, "Base.lproj/Main.storyboardc/a b.nib", b"nib");
    put(at, "한글 & <이름>.txt", b"name");
    put(at, ".DS_Store", b"junk");
    std::os::unix::fs::symlink("PkgInfo", at.join("PlugIns.DS_Store")).unwrap();
    put(at, "empty", b"");
    put(at, "big.bin", &vec![7; 300_000]);
    put(at, "Frameworks/libloose.dylib", &Slice::dylib().build());
    put(at, "Frameworks/A.framework/Info.plist", &info("kr.test.A", "A"));
    put(at, "Frameworks/A.framework/A", &fat(&[Slice::dylib().build(), Slice { bits64: false, ..Slice::dylib() }.build()]));
    put(at, "Frameworks/A.framework/res/x.txt", b"x");
    put(at, "PlugIns/W.appex/Info.plist", &info("kr.test.app.W", "W"));
    put(at, "PlugIns/W.appex/W", &Slice { space: Some(40_000), ..Slice::default() }.build());
    put(at, "PlugIns/W.appex/Frameworks/B.framework/Info.plist", &info("kr.test.B", "B"));
    put(at, "PlugIns/W.appex/Frameworks/B.framework/B", &Slice { info: info("kr.test.other", "B"), ..Slice::dylib() }.build());
    put(at, "PlugIns/W.appex/embedded.mobileprovision", b"old");
    std::os::unix::fs::symlink("W", at.join("PlugIns/W.appex/PkgInfo")).unwrap();
    put(at, "Frameworks/OnlyResources.framework/Info.plist", &info("kr.test.C", "missing"));
    put(at, "App.dSYM/Contents/Resources/DWARF/App", &Slice::default().build());
    fs::create_dir_all(at.join("empty folder")).unwrap();
    std::os::unix::fs::symlink("x.txt", at.join("Frameworks/A.framework/res/link")).unwrap();
    std::os::unix::fs::symlink("Frameworks/A.framework", at.join("folder link")).unwrap();
}

/// Every path below `root` with what it is, to see whether something changed.
pub fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            let what = if m.is_symlink() {
                [b"link ", fs::read_link(&p).unwrap().as_os_str().as_encoded_bytes()].concat()
            } else if m.is_dir() {
                walk(root, &p, out);
                b"folder".to_vec()
            } else {
                fs::read(&p).unwrap()
            };
            out.push((p.strip_prefix(root).unwrap().into(), what));
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

// MARK: Zips

/// A zip entry, every field free to be wrong.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: Vec<u8>,
    /// As it is in the archive
    pub data: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub crc: u32,
    pub size: u32,
    /// Unix mode, 0 for none
    pub mode: u32,
    /// Where its data is, if not its own: then it has none in the archive
    pub at: Option<u32>,
    /// Extra fields, in the directory
    pub extra: Vec<u8>,
}

impl Entry {
    pub fn stored(name: &str, data: &[u8]) -> Entry {
        Entry { name: name.into(), data: data.into(), method: 0, flags: 0, crc: rsign::hash::crc32(0, data), size: data.len() as u32, mode: 0o100644, at: None, extra: vec![] }
    }

    pub fn deflated(name: &str, data: &[u8]) -> Entry {
        let mut c = flate2::Compress::new(flate2::Compression::new(6), false);
        let mut out = Vec::with_capacity(data.len() + data.len() / 100 + 100);
        assert_eq!(c.compress_vec(data, &mut out, flate2::FlushCompress::Finish).unwrap(), flate2::Status::StreamEnd);
        Entry { data: out, method: 8, ..Entry::stored(name, data) }
    }

    pub fn link(name: &str, target: &str) -> Entry {
        Entry { mode: 0o120755, ..Entry::stored(name, target.as_bytes()) }
    }
}

pub fn zip(entries: &[Entry]) -> Vec<u8> {
    let (mut b, mut dir) = (Vec::new(), Vec::new());
    for e in entries {
        let at = e.at.unwrap_or(b.len() as u32);
        let mut f = Vec::new();
        for v in [20, e.flags, e.method, 0, 0] {
            f.extend(v.to_le_bytes());
        }
        for v in [e.crc, e.data.len() as u32, e.size] {
            f.extend(v.to_le_bytes());
        }
        f.extend((e.name.len() as u16).to_le_bytes());
        if e.at.is_none() {
            b.extend([b"PK\x03\x04", &f[..], &[0; 2], &e.name, &e.data].concat());
        }
        dir.extend([b"PK\x01\x02\x14\x03", &f[..], &(e.extra.len() as u16).to_le_bytes(), &[0; 6]].concat());
        dir.extend((e.mode << 16).to_le_bytes());
        dir.extend(at.to_le_bytes());
        dir.extend([&e.name[..], &e.extra].concat());
    }
    let (count, at) = (entries.len() as u16, b.len() as u32);
    b.extend(&dir);
    b.extend(b"PK\x05\x06\0\0\0\0");
    b.extend([count.to_le_bytes(), count.to_le_bytes()].concat());
    b.extend([(dir.len() as u32).to_le_bytes(), at.to_le_bytes()].concat());
    b.extend([0, 0]);
    b
}
