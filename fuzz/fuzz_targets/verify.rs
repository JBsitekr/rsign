//! A signed app with some bytes changed: verify and compare must cope with whatever they find, and
//! notice when a file is not what it was.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{put, snapshot, Tmp};
use libfuzzer_sys::fuzz_target;
use rsign::{bundle::sign_folder, verify};
use std::{fs, path::PathBuf, sync::OnceLock};

struct Setup {
    dir: Tmp,
    files: Vec<(PathBuf, Vec<u8>)>,
}

fuzz_target!(|input: (u8, Vec<(u16, u8)>, Option<Vec<u8>>)| {
    static SETUP: OnceLock<Setup> = OnceLock::new();
    let s = SETUP.get_or_init(|| {
        let dir = Tmp::new();
        for n in ["a.app", "b.app"] {
            let app = dir.path(n);
            put(&app, "Info.plist", &common::info("a.b", "T"));
            put(&app, "T", &common::Slice { linkedit: 10, code: 100, ..Default::default() }.build());
            put(&app, "F.framework/Info.plist", &common::info("a.b.f", "F"));
            put(&app, "F.framework/F", &common::Slice { linkedit: 10, code: 100, ..common::Slice::dylib() }.build());
            put(&app, "ko.lproj/x", b"x");
            sign_folder(&app, &common::ec().asset(), false).unwrap();
        }
        let files = snapshot(&dir.path("a.app")).into_iter().filter(|f| f.1 != b"folder").collect();
        Setup { dir, files }
    });
    let (which, changes, replace) = input;
    let (rel, old) = &s.files[which as usize % s.files.len()];
    let mut new = replace.unwrap_or_else(|| old.clone());
    // the interesting part of an executable is its signature
    let from = if new.len() > 4096 && changes.len() % 2 == 1 { new.len() - 45_000.min(new.len()) } else { 0 };
    for (at, v) in &changes {
        let n = new.len() - from;
        if n > 0 {
            new[from + *at as usize % n] = *v;
        }
    }
    let (a, b) = (s.dir.path("a.app"), s.dir.path("b.app"));
    fs::write(a.join(rel), &new).unwrap();
    let result = verify::verify(&a);
    let _ = verify::compare(&a, &b);
    let _ = verify::entitlements(&a.join(rel));
    fs::write(a.join(rel), old).unwrap();
    // CodeResources can change in ways that mean the same, and a signature has unused parts
    if rel.ends_with("x") || rel.ends_with("embedded.mobileprovision") || rel.ends_with("Info.plist") {
        assert_eq!(result.is_ok(), new == *old, "{result:?}");
    }
});
