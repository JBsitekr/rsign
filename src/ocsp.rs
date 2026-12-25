//! Is a certificate revoked? The question to the issuer's server is written here, and the reply read
//! (OCSP). Sending it is up to the caller.

use crate::{apple_certs, sign::Asset};
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    ocsp::{OcspCertId, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus},
    stack::Stack,
    x509::{store::X509StoreBuilder, X509},
};

pub struct Check {
    pub url: String,
    pub request: Vec<u8>,
    /// Certificate expiry, seconds since 1970 (None if unreadable)
    pub expires: Option<i64>,
    id: OcspCertId,
    chain: Vec<X509>,
    trust: Vec<X509>,
}

pub fn request(prov: &[u8], p12: &[u8], password: &str) -> Result<Check, String> {
    let asset = Asset::load(p12, password, prov, None)?;
    // the chain may have come with the p12, so it doesn't say whom to trust
    for_cert(&asset.cert, asset.chain()?, apple_certs::all().map_err(|e| e.to_string())?)
}

/// The request for `cert`. `chain`: the certificates above it, its issuer first. `trust`: those that
/// the signature of a reply must lead to.
pub fn for_cert(cert: &X509, chain: Vec<X509>, trust: Vec<X509>) -> Result<Check, String> {
    let url = cert.ocsp_responders().ok().and_then(|s| Some(s.iter().next()?.to_string())).ok_or("the certificate doesn't say where to ask")?;
    let id = || OcspCertId::from_cert(MessageDigest::sha1(), cert, chain.first().ok_or("no issuer")?).map_err(|e| e.to_string());
    let mut req = OcspRequest::new().map_err(|e| e.to_string())?;
    req.add_id(id()?).map_err(|e| e.to_string())?;
    let expires = Asn1Time::from_unix(0).ok().and_then(|epoch| epoch.diff(cert.not_after()).ok()).map(|d| d.days as i64 * 86400 + d.secs as i64);
    Ok(Check { url, request: req.to_der().map_err(|e| e.to_string())?, expires, id: id()?, chain, trust })
}

/// OCSP status of the certificate (0 good, 1 revoked, 2 unknown), or (message, show expiry).
pub fn status(c: &Check, reply: &[u8]) -> Result<i32, (String, bool)> {
    let resp = OcspResponse::from_der(reply).map_err(|_| ("the reply can't be read".to_string(), false))?;
    if resp.status() != OcspResponseStatus::SUCCESSFUL {
        return Err((format!("the server refuses to answer ({})", resp.status().as_raw()), false));
    }
    let basic = resp.basic().map_err(|_| ("the reply can't be read".to_string(), false))?;
    // it comes over plain HTTP, so it only counts if the issuer (or its delegated responder) signed it
    let verified = (|| {
        let mut store = X509StoreBuilder::new().ok()?;
        c.trust.iter().try_for_each(|t| store.add_cert(t.clone())).ok()?;
        let mut certs = Stack::new().ok()?;
        c.chain.iter().try_for_each(|t| certs.push(t.clone())).ok()?;
        basic.verify(&certs, &store.build(), OcspFlag::empty()).ok()
    })();
    if verified.is_none() {
        return Err(("the reply has no valid signature".into(), false));
    }
    let s = basic.find_status(&c.id).ok_or(("the reply is about another certificate".to_string(), true))?;
    // a replayed old reply: thisUpdate/nextUpdate must cover now (5 minutes of clock slack)
    if s.check_validity(300, None).is_err() {
        return Err(("the reply is out of date".into(), true));
    }
    Ok(s.status.as_raw())
}
