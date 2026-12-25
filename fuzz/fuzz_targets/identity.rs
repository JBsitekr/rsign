//! Any bytes as a certificate, a profile, entitlements or an OCSP reply.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use rsign::{ocsp, sign};
use std::sync::OnceLock;

fuzz_target!(|data: &[u8]| {
    static CHECK: OnceLock<ocsp::Check> = OnceLock::new();
    let id = common::ec();
    let Some((&what, data)) = data.split_first() else { return };
    match what % 4 {
        0 => {
            let _ = sign::p12_password_ok(data, common::PASSWORD);
        }
        1 => {
            if let Ok(a) = sign::Asset::load(&id.p12, common::PASSWORD, data, None) {
                let _ = (a.check(), a.doubts());
            }
        }
        2 => {
            if let Ok(a) = sign::Asset::load(&id.p12, common::PASSWORD, &id.profile, Some(data.to_vec())) {
                let _ = a.check();
            }
        }
        _ => {
            // signed for another certificate each time, so this is about reading it
            let _ = ocsp::status(CHECK.get_or_init(|| common::Responder::new().check()), data);
        }
    }
});
