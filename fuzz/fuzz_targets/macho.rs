//! Any bytes as an executable: load command edits, reading entitlements, signing.
//! If signing says it worked, the signature must be right.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use rsign::{dylib, macho, sign::Asset, verify};
use std::{collections::BTreeSet, fs, path::PathBuf, sync::OnceLock};

fuzz_target!(|data: &[u8]| {
    static SETUP: OnceLock<(Asset, PathBuf)> = OnceLock::new();
    let (asset, file) = SETUP.get_or_init(|| (common::ec().asset(), std::env::temp_dir().join(format!("fuzz-macho-{}", std::process::id()))));
    let Some((&how, data)) = data.split_first() else { return };
    fs::write(file, data).unwrap();
    let _ = verify::entitlements(file);
    let _ = verify::verify(file);
    if let Some(before) = dylib::list(file) {
        if how & 1 != 0 && dylib::inject(file, "@rpath/new.dylib", how & 2 != 0) {
            let after = dylib::list(file).unwrap();
            assert!(after.iter().any(|d| d == "@rpath/new.dylib") && after.len() >= before.len());
            if how & 4 != 0 {
                assert!(dylib::change(file, "@rpath/new.dylib", "@rpath/x"));
            }
        }
        if how & 8 != 0 && !before.is_empty() {
            assert!(dylib::remove(file, &BTreeSet::from([before[0].clone()])));
            assert!(!dylib::list(file).unwrap().contains(&before[0]));
        }
    }
    let zero = [0; 32];
    if let Ok(Some(sums)) = macho::draft(file, asset, None, true).and_then(|d| d.sign(zero)) {
        assert_eq!(sums, rsign::hash::sums(&fs::read(file).unwrap()));
        verify::verify(file).unwrap();
        // and once more, now that there is room
        macho::draft(file, asset, None, false).and_then(|d| d.sign(zero)).unwrap();
        verify::verify(file).unwrap();
    }
});
