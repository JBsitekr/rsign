//! Any bytes as an IPA: unpacking must not touch anything outside, and what was unpacked must
//! survive being packed again.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::snapshot;
use libfuzzer_sys::fuzz_target;
use rsign::{pack, verify, zip};
use std::fs;

fuzz_target!(|data: &[u8]| {
    let t = common::Tmp::new();
    common::put(&t.0, "outside/keep", b"mine");
    let (from, ipa, out) = (t.path("from.ipa"), t.path("a.ipa"), t.path("T.app"));
    fs::write(&from, data).unwrap();
    let done = zip::extract(&from, &out, None).is_ok();
    let names: Vec<_> = fs::read_dir(&t.0).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(names.iter().all(|n| n == "outside" || n == "T.app" || n == "from.ipa"));
    assert_eq!(snapshot(&t.path("outside")), [("keep".into(), b"mine".to_vec())]);
    if done {
        let level = data.len() as u32 % 3;
        pack::write(&out, &ipa, level, None, None).unwrap();
        verify::ipa_matches(&ipa, &out).unwrap();
        zip::extract(&ipa, &t.path("again"), None).unwrap();
        assert!(snapshot(&t.path("again/Payload/T.app")) == snapshot(&out));
        // the apps in it, with files copied from the IPA
        for app in fs::read_dir(out.join("Payload")).into_iter().flatten().map(|e| e.unwrap().path()).filter(|p| p.is_dir()) {
            pack::write(&app, &ipa, 1, Some(&from), None).unwrap();
            verify::ipa_matches(&ipa, &app).unwrap();
        }
    }
});
