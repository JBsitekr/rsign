//! What a reply about a certificate is worth.

mod common;

use common::{Responder, OCSP, PASSWORD};
use rsign::ocsp::{request, status};

#[test]
fn replies() {
    let (r, stranger) = (Responder::new(), Responder::new());
    let c = r.check();
    assert_eq!(c.url, OCSP);
    assert!(c.expires.is_some() && !c.request.is_empty());
    for s in 0..3 {
        assert_eq!(status(&c, &r.reply(&r, s, -60, 3600)), Ok(s));
    }
    let refused = |reply: &[u8], why: &str| {
        let e = status(&c, reply).unwrap_err();
        assert!(e.0.contains(why), "{e:?}");
    };
    refused(&r.reply(&r, 0, -7200, -3600), "out of date");
    refused(&r.reply(&r, 0, 3600, 7200), "out of date");
    refused(&r.reply(&r.sibling(), 0, -60, 3600), "another certificate"); // somebody else's is good
    refused(&stranger.reply(&r, 0, -60, 3600), "signature");
    refused(b"", "can't be read");
    refused(&[0x30, 3, 0x0a, 1, 6], "refuses to answer (6)");
}

/// A p12 can bring the certificate of its issuer along, but not say whose replies to believe.
#[test]
fn only_apple_is_trusted() {
    let r = Responder::new();
    let id = r.identity();
    let c = request(&id.profile, &id.p12, PASSWORD).unwrap();
    assert_eq!(c.request, r.check().request);
    assert!(status(&c, &r.reply(&r, 0, -60, 3600)).unwrap_err().0.contains("signature"));
}

/// No change to a reply makes a revoked certificate a good one.
#[test]
fn changed_replies() {
    let r = Responder::new();
    let (c, reply) = (r.check(), r.reply(&r, 1, -60, 3600));
    for i in 0..reply.len() {
        for v in [reply[i] ^ 1, reply[i] ^ 0x80, 0, 0xff] {
            let mut b = reply.clone();
            b[i] = v;
            assert!(!matches!(status(&c, &b), Ok(s) if s != 1), "{i} {v}");
        }
        assert!(status(&c, &reply[..i]).is_err());
    }
}
