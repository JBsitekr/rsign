//! Apps of any shape: nested bundles, all kinds of executables, odd names, links.
//! Signing must work, the signature must be right, and an IPA of it must give the same app back.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "../shapes.rs"]
mod shapes;

use common::snapshot;
use libfuzzer_sys::fuzz_target;
use rsign::{bundle::sign_folder, pack, sign::Asset, verify, zip};
use shapes::{build, Bundle};
use std::sync::OnceLock;

fuzz_target!(|input: (Bundle, bool, u8)| {
    static ASSET: OnceLock<Asset> = OnceLock::new();
    let asset = ASSET.get_or_init(|| common::ec().asset());
    let (bundle, remove, level) = input;
    let t = common::Tmp::new();
    let app = t.path("T.app");
    build(&bundle, &app, 0);
    sign_folder(&app, asset, remove).unwrap();
    verify::verify(&app).unwrap();
    sign_folder(&app, asset, remove).unwrap();
    verify::verify(&app).unwrap();
    let ipa = t.path("a.ipa");
    pack::write(&app, &ipa, (level % 4) as u32, None, None).unwrap();
    verify::ipa_matches(&ipa, &app).unwrap();
    zip::extract(&ipa, &t.path("out"), None).unwrap();
    assert!(snapshot(&t.path("out/Payload/T.app")) == snapshot(&app));
});
