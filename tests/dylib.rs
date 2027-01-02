//! Load command edits on made-up executables.

mod common;

use common::*;
use rsign::{dylib, macho, verify};
use std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt};

const SYSTEM: &str = "/usr/lib/libSystem.B.dylib";

#[test]
fn list_inject_change_remove() {
    let t = Tmp::new();
    let exe = t.path("T");
    let thin = Slice::default().build();
    for (slices, file) in [(1, thin.clone()), (1, Slice { bits64: false, ..Slice::default() }.build()), (2, fat(&[thin.clone(), Slice { free: 300, ..Slice::dylib() }.build()]))] {
        fs::write(&exe, &file).unwrap();
        let has = |want: &[&str]| assert_eq!(dylib::list(&exe).unwrap(), want.repeat(slices));
        has(&[SYSTEM]);
        assert!(dylib::inject(&exe, "@rpath/a.dylib", false));
        assert!(dylib::inject(&exe, "@rpath/a.dylib", true)); // only switches the kind
        has(&[SYSTEM, "@rpath/a.dylib"]);
        for new in ["@rpath/b.dylib", "12345678", "x"] {
            let old = dylib::list(&exe).unwrap()[1].clone();
            assert!(dylib::change(&exe, &old, new), "{new}");
            has(&[SYSTEM, new]);
        }
        // if nothing can or must be changed, the file isn't touched: it may have other names
        let _ = fs::remove_file(t.path("other"));
        fs::hard_link(&exe, t.path("other")).unwrap();
        let state = || fs::metadata(&exe).map(|m| (m.ino(), m.nlink(), m.ctime(), m.ctime_nsec())).unwrap();
        let before = state();
        assert!(!dylib::change(&exe, "not there", "y"));
        assert!(!dylib::change(&exe, "x", &"y".repeat(100)));
        assert!(dylib::remove(&exe, &BTreeSet::from(["not there".to_string()])));
        assert!(dylib::inject(&exe, "x", true));
        assert_eq!(state(), before);
        has(&[SYSTEM, "x"]);
        assert!(dylib::remove(&exe, &BTreeSet::from(["x".to_string(), "not there".to_string()])));
        has(&[SYSTEM]);
        assert!(fs::read(&exe).unwrap() == file, "not as it was");
    }
}

/// Some tools leave a header that says the load commands are longer than they are.
#[test]
fn commands_shorter_than_the_header_says() {
    let t = Tmp::new();
    let (exe, asset) = (t.path("T"), rsa().asset());
    let mut file = Slice { free: 400, ..Slice::default() }.build();
    let size = u32::from_le_bytes(file[20..24].try_into().unwrap());
    file[20..24].copy_from_slice(&(size + 128).to_le_bytes());
    fs::write(&exe, &file).unwrap();
    let sign = || {
        macho::draft(&exe, &asset, None, false).and_then(|d| d.sign([0; 32])).unwrap();
        verify::verify(&exe).unwrap();
    };
    sign();
    fs::write(&exe, &file).unwrap();
    for name in ["a", "b"] {
        assert!(dylib::inject(&exe, name, true));
    }
    assert_eq!(dylib::list(&exe).unwrap(), [SYSTEM, "a", "b"]);
    assert!(dylib::remove(&exe, &BTreeSet::from(["a".to_string()])));
    assert_eq!(dylib::list(&exe).unwrap(), [SYSTEM, "b"]);
    sign();
    assert_eq!(dylib::list(&exe).unwrap(), [SYSTEM, "b"]);
}

/// Without room nothing is written, in none of the slices.
#[test]
fn all_or_nothing() {
    let t = Tmp::new();
    let exe = t.path("T");
    let file = fat(&[Slice { free: 500, ..Slice::default() }.build(), Slice { free: 10, ..Slice::default() }.build()]);
    fs::write(&exe, &file).unwrap();
    assert!(!dylib::inject(&exe, "@rpath/a.dylib", true));
    assert!(fs::read(&exe).unwrap() == file);
    // 40 bytes for this command, and 16 for the one that signing adds to a file that has none
    let asset = ec().asset();
    for (space, least) in [(None, 56), (Some(100), 40)] {
        for (free, fits) in [(least - 1, false), (least, true)] {
            fs::write(&exe, Slice { free, space, ..Slice::default() }.build()).unwrap();
            assert_eq!(dylib::inject(&exe, "@rpath/a.dylib", true), fits, "{free}");
            macho::draft(&exe, &asset, None, false).and_then(|d| d.sign([0; 32])).unwrap();
        }
    }
    fs::write(&exe, b"#!/bin/sh and more").unwrap();
    assert!(dylib::list(&exe).is_none() && !dylib::inject(&exe, "a", true) && !dylib::remove(&exe, &BTreeSet::new()) && !dylib::change(&exe, "a", "b"));
    // a new name for it: in the slices that load it, or in none if one has no room
    let loads = |all: &[&[&str]]| fat(&all.iter().map(|names| Slice { dylibs: names.iter().map(|n| n.to_string()).collect(), ..Slice::default() }.build()).collect::<Vec<_>>());
    fs::write(&exe, loads(&[&["first"], &[SYSTEM]])).unwrap();
    assert!(dylib::change(&exe, "first", "next") && dylib::list(&exe).unwrap() == ["next", SYSTEM]);
    fs::write(&exe, loads(&[&["first"], &["x", "first"]])).unwrap();
    assert!(dylib::change(&exe, "x", "1234567"));
    assert!(!dylib::change(&exe, "first", "12345678") && dylib::list(&exe).unwrap() == ["first", "1234567", "first"]);
    std::os::unix::fs::symlink("T", t.path("link")).unwrap();
    fs::write(&exe, &file).unwrap();
    assert!(!dylib::remove(&t.path("link"), &BTreeSet::new()));
    assert!(verify::entitlements(&exe).is_none());
}
