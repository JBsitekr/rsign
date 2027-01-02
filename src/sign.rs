//! Signing identity, the blobs of a code signature, and the CMS signature.
//! Port of zsign openssl.cpp (ZSignAsset) and signing.cpp.

use crate::{apple_certs, hash, plists};
use foreign_types::ForeignType;
use openssl::{
    asn1::Asn1Time,
    error::ErrorStack,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    stack::Stack,
    x509::{X509VerifyResult, X509},
};
use plist::{Dictionary, Value};
use std::{
    os::raw::{c_char, c_int, c_uint, c_void},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::SystemTime,
};

pub type Res<T> = Result<T, String>;

pub struct Asset {
    pub subject_cn: String,
    pub team_id: String,
    pub entitlements: Vec<u8>,
    pub prov_data: Vec<u8>,
    pub cert: X509,
    pub key: PKey<Private>,
    /// Certificates that came with the signer's
    others: Vec<X509>,
    common: OnceLock<Common>,
    /// Time spent making CMS signatures, on all cores together
    pub cms_nanos: AtomicU64,
}

/// What all signatures made with an identity have in common.
struct Common {
    /// The certificates above the signer's
    chain: Stack<X509>,
    /// Entitlement blobs and their hashes: XML and DER for executables, an empty one for the rest
    ent: Blob,
    der: Blob,
    no_ent: Blob,
    exec_seg_flags: u64,
    /// The longest a CMS signature gets
    cms_len: usize,
}

/// A blob and its hash
type Blob = (Vec<u8>, [u8; 32]);

/// The profile's plist is stored verbatim inside its CMS envelope.
pub fn profile_plist(prov: &[u8]) -> Res<Value> {
    let start = find(prov, b"<?xml").ok_or("no plist in profile")?;
    let end = find(&prov[start..], b"</plist>").ok_or("no plist end in profile")? + start + 8;
    plists::read(&prov[start..end]).map_err(|e| format!("profile plist: {e}"))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

impl Asset {
    /// `p12`: the certificate and its private key; or only the key, as PEM or DER, if the profile
    /// has the certificate. `prov`: the profile. `entitlements_file`: used instead of the profile's.
    pub fn load(p12: &[u8], password: &str, prov: &[u8], entitlements_file: Option<Vec<u8>>) -> Res<Asset> {
        let profile = profile_plist(prov)?;
        let pd = profile.as_dictionary().ok_or("profile is not a dict")?;
        let ent = pd.get("Entitlements").and_then(|v| v.as_dictionary()).cloned().unwrap_or_default();
        let team_id = pd.get("TeamIdentifier").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_string()).unwrap_or("").to_string();
        if team_id.is_empty() {
            return Err("Can't find TeamId".into());
        }
        let entitlements = match entitlements_file {
            Some(e) if e.starts_with(b"bplist") => plists::write(&plists::read(&e).map_err(|e| format!("entitlements plist: {e}"))?),
            Some(e) => e,
            None => plists::write(&Value::Dictionary(ent)),
        };

        let (key, cert, others) = if find(p12, b"PRIVATE KEY-----").is_some() {
            (PKey::private_key_from_pem_passphrase(p12, password.as_bytes()).map_err(|e| format!("private key: {e}"))?, None, None)
        } else if let Ok(key) = PKey::private_key_from_der(p12) {
            (key, None, None)
        } else {
            let old = |e: &ErrorStack| e.errors().iter().any(|e| e.reason() == Some("unsupported"));
            // a p12 without a password opens whatever was typed, as in p12_password_ok
            let parsed = parse_p12(p12, password).or_else(|e| parse_p12(p12, "").map_err(|again| if old(&again) { again } else { e })).map_err(|e| {
                format!("p12: {} ({e})", if old(&e) { "its old encryption needs the \"legacy\" module of OpenSSL, which is missing here" } else { "wrong password, or a damaged file" })
            })?;
            (parsed.pkey.ok_or("no private key in p12")?, parsed.cert, parsed.ca)
        };
        let matches = |c: &X509| c.public_key().map(|k| k.public_eq(&key)).unwrap_or(false);
        let mut cert = cert.filter(|c| matches(c));
        if cert.is_none() {
            for d in pd.get("DeveloperCertificates").and_then(|v| v.as_array()).into_iter().flatten() {
                if let Some(c) = d.as_data().and_then(|b| X509::from_der(b).ok()) {
                    if matches(&c) {
                        cert = Some(c);
                        break;
                    }
                }
            }
        }
        let cert = cert.ok_or("Can't find paired certificate and private key")?;
        #[allow(deprecated)] // as_utf8 cuts at an interior NUL, same as zsign's C string
        let subject_cn = cert
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|e| e.data().as_utf8().ok().map(|s| s.to_string()))
            .ok_or("no subject CN")?;
        let others = others.into_iter().flatten().collect();
        Ok(Asset { subject_cn, team_id, entitlements, prov_data: prov.to_vec(), cert, key, others, common: OnceLock::new(), cms_nanos: AtomicU64::new(0) })
    }

    /// The certificates above the signer's, its issuer first: those that came with it, or Apple's.
    pub fn chain(&self) -> Res<Vec<X509>> {
        let apple = apple_certs::all().map_err(|e| e.to_string())?;
        // anybody can make a certificate with the name of an issuer, so for the ones that came along
        // the signature counts too
        let signed = |cert: &X509, by: &X509| by.public_key().is_ok_and(|k| cert.verify(&k).unwrap_or(false));
        let issuer = |cert: &X509| self.others.iter().filter(|c| signed(cert, c)).chain(&apple).find(|c| c.issued(cert) == X509VerifyResult::OK).cloned();
        let mut chain = vec![issuer(&self.cert).ok_or("Can't find the issuer of the certificate. Is it one from Apple?")?];
        // up to a root, which is its own issuer; the limit is for certificates that issued each other
        while chain.len() < 8 {
            let last = &chain[chain.len() - 1];
            match issuer(last) {
                Some(next) if next != *last => chain.push(next),
                _ => break,
            }
        }
        Ok(chain)
    }

    /// Why iOS will refuse what this signs, as far as that can be told from here.
    pub fn doubts(&self) -> Vec<&'static str> {
        let profile = profile_plist(&self.prov_data).ok().and_then(Value::into_dictionary).unwrap_or_default();
        let listed = |d: &Value| d.as_data().and_then(|b| X509::from_der(b).ok()).is_some_and(|c| c == self.cert);
        let all = [
            (!profile.get("DeveloperCertificates").and_then(Value::as_array).is_some_and(|a| a.iter().any(listed)), "the profile doesn't list this certificate"),
            (profile.get("ExpirationDate").and_then(Value::as_date).is_some_and(|d| SystemTime::from(d) < SystemTime::now()), "the profile has expired"),
            (Asn1Time::days_from_now(0).is_ok_and(|now| *self.cert.not_after() < now), "the certificate has expired"),
        ];
        all.into_iter().filter(|d| d.0).map(|d| d.1).collect()
    }

    /// Fails if this identity can't sign anything. For callers to ask before they change a file.
    pub fn check(&self) -> Res<()> {
        self.common().map(|_| ())
    }

    fn common(&self) -> Res<&Common> {
        if let Some(c) = self.common.get() {
            return Ok(c);
        }
        let mut chain = Stack::new().map_err(|e| e.to_string())?;
        for c in self.chain()? {
            chain.push(c).map_err(|e| e.to_string())?;
        }
        let ent = plists::read(&self.entitlements).map_err(|e| format!("entitlements plist: {e}"))?;
        let ent = ent.as_dictionary().ok_or("entitlements plist: not a dictionary")?;
        // they go into the signature as they are
        let text = String::from_utf8_lossy(&self.entitlements);
        let ends = || text.rsplit_once("</plist").is_some_and(|(_, rest)| rest.trim_start().starts_with('>'));
        if !text.contains("<dict") || (text.contains("<plist") && !ends()) {
            return Err("entitlements plist: not XML, or cut off".into());
        }
        let hashed = |magic, body: &[u8]| {
            let b = blob(magic, body);
            let hash = hash::sha256(&b);
            (b, hash)
        };
        // the length is always the same with an RSA key; an ECDSA signature varies by a few bytes
        let trial = cms(self, &chain, b"", &[0; 32])?;
        let debug = ent.get("get-task-allow").and_then(Value::as_boolean) == Some(true);
        let common = Common {
            chain,
            ent: hashed(0xfade7171, &self.entitlements),
            der: hashed(0xfade7172, &plists::entitlements_der(ent)?),
            no_ent: hashed(0xfade7171, [plists::HEAD, "<dict/>\n", plists::TAIL].concat().as_bytes()),
            // the main binary, which may load unsigned code while it is debugged
            exec_seg_flags: 0x1 | if debug { 0x10 } else { 0 },
            cms_len: trial.len() + if self.key.rsa().is_ok() { 0 } else { 16 },
        };
        Ok(self.common.get_or_init(|| common))
    }
}

// MARK: - Blobs

fn be32(o: &mut Vec<u8>, v: u32) {
    o.extend_from_slice(&v.to_be_bytes());
}

fn blob(magic: u32, body: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(body.len() + 8);
    be32(&mut o, magic);
    be32(&mut o, body.len() as u32 + 8);
    o.extend_from_slice(body);
    o
}

fn padded(o: &mut Vec<u8>, s: &[u8]) {
    be32(o, s.len() as u32);
    o.extend_from_slice(s);
    o.resize(o.len() + (4 - s.len() % 4) % 4, 0);
}

/// Designated requirement: identifier, anchor apple generic, leaf CN, WWDR intermediate.
pub fn requirements(bundle_id: &str, subject_cn: &str) -> Vec<u8> {
    if bundle_id.is_empty() || subject_cn.is_empty() {
        let mut o = Vec::new();
        be32(&mut o, 0xfade0c01);
        be32(&mut o, 12);
        be32(&mut o, 0);
        return o;
    }
    let mut e = Vec::new();
    be32(&mut e, 1); // expression form
    be32(&mut e, 6); // and
    be32(&mut e, 2); // ident
    padded(&mut e, bundle_id.as_bytes());
    be32(&mut e, 6);
    be32(&mut e, 15); // apple generic anchor
    be32(&mut e, 6);
    be32(&mut e, 11); // cert field
    be32(&mut e, 0); // leaf
    padded(&mut e, b"subject.CN");
    be32(&mut e, 1); // equal
    padded(&mut e, subject_cn.as_bytes());
    be32(&mut e, 14); // cert generic
    be32(&mut e, 1); // intermediate
    padded(&mut e, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x02, 0x01]);
    be32(&mut e, 0); // exists
    let inner_len = 8 + e.len() as u32;
    let mut o = Vec::new();
    be32(&mut o, 0xfade0c01);
    be32(&mut o, 20 + inner_len);
    be32(&mut o, 1);
    be32(&mut o, 3); // designated
    be32(&mut o, 20);
    be32(&mut o, 0xfade0c00);
    be32(&mut o, inner_len);
    o.extend(e);
    o
}

/// What one slice's signature states about it.
pub struct Slip<'a> {
    pub id: &'a str,
    /// Bytes covered by the signature: the slice up to where the signature starts
    pub code_len: u32,
    pub exec_seg_limit: u64,
    pub is_execute: bool,
}

/// The blobs of one slice's signature (zsign ZArchO::BuildCodeSignature), waiting for hashes.
/// Those don't change how long it is.
pub struct Seal<'a> {
    asset: &'a Asset,
    common: &'a Common,
    /// The CodeDirectory
    dir: Vec<u8>,
    req: Vec<u8>,
    ent: &'a [u8],
    der: &'a [u8],
}

impl<'a> Seal<'a> {
    pub fn new(asset: &'a Asset, s: &Slip) -> Res<Seal<'a>> {
        let common = asset.common()?;
        let req = requirements(s.id, &asset.subject_cn);
        // slots -1, -2, ...: (Info.plist), requirements, (CodeResources), unused, entitlements, unused, DER entitlements
        let (none, reqs) = ([0; 32], hash::sha256(&req));
        let (ent, der, dir) = if s.is_execute {
            let (ent, der) = (&common.ent, &common.der);
            (&ent.0[..], &der.0[..], code_directory(asset, s, common.exec_seg_flags, &[none, reqs, none, none, ent.1, none, der.1]))
        } else {
            (&common.no_ent.0[..], &[][..], code_directory(asset, s, 0, &[none, reqs, none, none, common.no_ent.1]))
        };
        Ok(Seal { asset, common, dir, req, ent, der })
    }

    /// Length of the finished signature.
    pub fn size(&self) -> usize {
        let parts = [&self.dir[..], &self.req, self.ent, self.der];
        12 + parts.iter().filter(|b| !b.is_empty()).map(|b| 8 + b.len()).sum::<usize>() + 8 + 8 + self.common.cms_len
    }

    /// The embedded signature. `pages`: hashes of the code. `info` and `resources`: of Info.plist
    /// and CodeResources, zero if there is none.
    pub fn finish(mut self, pages: &[u8], info: &[u8; 32], resources: &[u8; 32]) -> Res<Vec<u8>> {
        let at = self.dir.len() - pages.len();
        for (at, hashes) in [(at, pages), (at - 32, info), (at - 3 * 32, resources)] {
            self.dir[at..at + hashes.len()].copy_from_slice(hashes);
        }
        let t = std::time::Instant::now();
        let cms = blob(0xfade0b01, &cms(self.asset, &self.common.chain, &self.dir, &hash::sha256(&self.dir))?);
        self.asset.cms_nanos.fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);

        let mut parts: Vec<(u32, &[u8])> = vec![(0, &self.dir), (2, &self.req), (5, self.ent), (7, self.der), (0x10000, &cms)];
        parts.retain(|p| !p.1.is_empty());
        let mut off = 12 + parts.len() * 8;
        let total = off + parts.iter().map(|p| p.1.len()).sum::<usize>();
        let mut o = Vec::with_capacity(total);
        be32(&mut o, 0xfade0cc0);
        be32(&mut o, total as u32);
        be32(&mut o, parts.len() as u32);
        for p in &parts {
            be32(&mut o, p.0);
            be32(&mut o, off as u32);
            off += p.1.len();
        }
        for p in &parts {
            o.extend_from_slice(p.1);
        }
        Ok(o)
    }
}

/// CodeDirectory (version 0x20400, SHA-256), the page hashes still zero. `special`: slots -1, -2, ...
fn code_directory(asset: &Asset, s: &Slip, flags: u64, special: &[[u8; 32]]) -> Vec<u8> {
    const HEADER: usize = 88;
    let slots = (s.code_len as usize).div_ceil(hash::PAGE);
    let team_at = HEADER + s.id.len() + 1;
    let hash_at = team_at + asset.team_id.len() + 1 + special.len() * 32;
    let total = hash_at + slots * 32;
    let mut o = Vec::with_capacity(total);
    // flags, spare2, scatter, spare3, the 64-bit code limit and the segment base stay 0
    for v in [0xfade0c02, total as u32, 0x20400, 0, hash_at as u32, HEADER as u32, special.len() as u32, slots as u32, s.code_len] {
        be32(&mut o, v);
    }
    o.extend_from_slice(&[32, 2, 0, 12]); // hash length and kind (SHA-256), platform, page size as a power of 2
    for v in [0, 0, team_at as u32, 0, 0, 0, 0, 0] {
        be32(&mut o, v);
    }
    o.extend_from_slice(&s.exec_seg_limit.to_be_bytes());
    o.extend_from_slice(&flags.to_be_bytes());
    for text in [s.id, &asset.team_id] {
        o.extend_from_slice(text.as_bytes());
        o.push(0);
    }
    special.iter().rev().for_each(|h| o.extend_from_slice(h));
    o.resize(total, 0);
    o
}

// MARK: - CMS (same OpenSSL calls as zsign GenerateCMS)

extern "C" {
    fn CMS_sign(cert: *mut c_void, key: *mut c_void, certs: *mut c_void, data: *mut c_void, flags: c_uint) -> *mut c_void;
    fn CMS_add1_signer(cms: *mut c_void, cert: *mut c_void, key: *mut c_void, md: *const c_void, flags: c_uint) -> *mut c_void;
    fn CMS_signed_add1_attr_by_OBJ(si: *mut c_void, obj: *const c_void, t: c_int, bytes: *const c_void, len: c_int) -> c_int;
    fn CMS_final(cms: *mut c_void, data: *mut c_void, dcont: *mut c_void, flags: c_uint) -> c_int;
    fn CMS_ContentInfo_free(cms: *mut c_void);
    fn i2d_CMS_ContentInfo(cms: *const c_void, out: *mut *mut u8) -> c_int;
    fn OBJ_txt2obj(s: *const c_char, no_name: c_int) -> *mut c_void;
    fn ASN1_OBJECT_free(o: *mut c_void);
    fn EVP_sha256() -> *const c_void;
    fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut c_void;
    fn BIO_free(b: *mut c_void) -> c_int;
    fn CRYPTO_free(p: *mut c_void, file: *const c_char, line: c_int);
}

/// The signature of a CodeDirectory, which also names its hash in two attributes of Apple's.
fn cms(asset: &Asset, chain: &Stack<X509>, cd: &[u8], cd_hash: &[u8; 32]) -> Res<Vec<u8>> {
    let failed = |what: &str| format!("{what}: {}", ErrorStack::get());
    // CMS_PARTIAL | CMS_DETACHED | CMS_NOSMIMECAP | CMS_BINARY
    let flags: c_uint = 0x4000 | 0x40 | 0x200 | 0x80;
    let mut d = Dictionary::new();
    d.insert("cdhashes".into(), Value::Array(vec![Value::Data(cd_hash[..20].to_vec())]));
    let plist = plists::write(&d.into());
    // SEQUENCE { OID sha256, OCTET STRING hash }
    let mut seq = vec![0x30, 0x2d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20];
    seq.extend_from_slice(cd_hash);
    unsafe {
        let cms = CMS_sign(std::ptr::null_mut(), std::ptr::null_mut(), chain.as_ptr() as *mut c_void, std::ptr::null_mut(), flags);
        if cms.is_null() {
            return Err(failed("CMS_sign"));
        }
        let done = (|| -> Res<Vec<u8>> {
            let si = CMS_add1_signer(cms, asset.cert.as_ptr() as *mut c_void, asset.key.as_ptr() as *mut c_void, EVP_sha256(), flags);
            if si.is_null() {
                return Err(failed("CMS_add1_signer"));
            }
            const OCTET_STRING: c_int = 4;
            const SEQUENCE: c_int = 16;
            for (id, kind, value) in [(c"1.2.840.113635.100.9.1", OCTET_STRING, &plist), (c"1.2.840.113635.100.9.2", SEQUENCE, &seq)] {
                let id = OBJ_txt2obj(id.as_ptr(), 1);
                let added = CMS_signed_add1_attr_by_OBJ(si, id, kind, value.as_ptr() as *const c_void, value.len() as c_int);
                ASN1_OBJECT_free(id);
                if added != 1 {
                    return Err(failed("CMS attribute"));
                }
            }
            let bio = BIO_new_mem_buf(cd.as_ptr() as *const c_void, cd.len() as c_int);
            if bio.is_null() {
                return Err(failed("BIO_new_mem_buf"));
            }
            let made = CMS_final(cms, bio, std::ptr::null_mut(), flags);
            BIO_free(bio);
            if made != 1 {
                return Err(failed("CMS_final"));
            }
            let mut p: *mut u8 = std::ptr::null_mut();
            let n = i2d_CMS_ContentInfo(cms, &mut p);
            if n <= 0 {
                return Err(failed("i2d_CMS"));
            }
            let v = std::slice::from_raw_parts(p, n as usize).to_vec();
            CRYPTO_free(p as *mut c_void, std::ptr::null(), 0);
            Ok(v)
        })();
        CMS_ContentInfo_free(cms);
        done
    }
}

/// Older p12 files use RC2/40-bit encryption, which OpenSSL 3 only has in the "legacy" provider
/// (zsign loaded it too). Loaded once, kept for the process.
fn load_legacy() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        for name in ["legacy", "default"] {
            if let Ok(p) = openssl::provider::Provider::try_load(None, name, true) {
                std::mem::forget(p);
            }
        }
    });
}

pub fn parse_p12(der: &[u8], password: &str) -> Result<openssl::pkcs12::ParsedPkcs12_2, ErrorStack> {
    load_legacy();
    Pkcs12::from_der(der)?.parse2(password)
}

/// Does this password open the p12, or does it have none?
pub fn p12_password_ok(der: &[u8], password: &str) -> bool {
    parse_p12(der, password).is_ok() || (!password.is_empty() && parse_p12(der, "").is_ok())
}
