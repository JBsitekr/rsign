//! Apps of any shape, for fuzz targets that need a proper app. Needs tests/common as crate::common.

use crate::common::{fat, info, put, Slice};
use arbitrary::Arbitrary;
use std::{fs, path::Path};

#[derive(Arbitrary, Debug)]
pub struct Shape {
    bits64: bool,
    execute: bool,
    free: u8,
    code: u16,
    linkedit: u16,
    space: Option<u16>,
    behind: u8,
    dylib: u8,
    info: bool,
}

impl Shape {
    fn build(&self) -> Vec<u8> {
        Slice {
            bits64: self.bits64,
            execute: self.execute,
            free: 16 + self.free as usize,
            code: 1 + self.code as usize,
            linkedit: self.linkedit as usize,
            space: self.space.map(|s| s as usize),
            behind: self.behind as usize,
            dylibs: vec!["d".repeat(self.dylib as usize)],
            info: if self.info { info("in.side", "x") } else { vec![] },
        }
        .build()
    }
}

#[derive(Arbitrary, Debug)]
pub struct Exe(Shape, Vec<Shape>);

impl Exe {
    pub fn build(&self) -> Vec<u8> {
        let all: Vec<_> = [&self.0].into_iter().chain(self.1.iter().take(2)).map(Shape::build).collect();
        if self.1.is_empty() { all[0].clone() } else { fat(&all[1..]) }
    }
}

#[derive(Arbitrary, Debug)]
pub enum Thing {
    File(u8, u8, Vec<u8>),
    Loose(u8, u8, Exe),
    Link(u8, u8, u8),
    Folder(u8),
    Bundle(u8, u8, Box<Bundle>),
}

#[derive(Arbitrary, Debug)]
pub struct Bundle {
    exe: Exe,
    binary_info: bool,
    things: Vec<Thing>,
}

const FOLDERS: &[&str] = &["", "Frameworks/", "PlugIns/", "ko.lproj/", "Base.lproj/", "a/b/c/", "A.dSYM/", "x.bundle/", "Watch/", "_CodeSignature/", "한글 폴더/"];
const NAMES: &[&str] = &["a", "b.txt", "libx.dylib", "PkgInfo", ".DS_Store", "locversion.plist", "embedded.mobileprovision", "& <x>", "이름", "a.b", "a-b", "version.plist", "CodeResources", "Info.plist2", "-", "ㄱ\u{301}", "a\\b"];

/// Writes the bundle to `at`.
pub fn build(b: &Bundle, at: &Path, depth: usize) {
    let mut plist = info(&format!("test.b{depth}"), "Exe");
    if b.binary_info {
        let v = rsign::plists::read(&plist).unwrap();
        plist.clear();
        v.to_writer_binary(&mut plist).unwrap();
    }
    put(at, "Info.plist", &plist);
    put(at, "Exe", &b.exe.build());
    for t in b.things.iter().take(8) {
        let path = |f: &u8, n: &u8| at.join(FOLDERS[*f as usize % FOLDERS.len()]).join(NAMES[*n as usize % NAMES.len()]);
        let free = |p: &Path| fs::symlink_metadata(p).is_err() && fs::create_dir_all(p.parent().unwrap()).is_ok();
        match t {
            Thing::File(f, n, data) if free(&path(f, n)) => fs::write(path(f, n), data).unwrap(),
            Thing::Loose(f, n, exe) if free(&path(f, n)) => fs::write(path(f, n), exe.build()).unwrap(),
            Thing::Link(f, n, to) if free(&path(f, n)) => std::os::unix::fs::symlink(NAMES[*to as usize % NAMES.len()], path(f, n)).unwrap(),
            // not where a file has the name of one of the folders above
            Thing::Folder(f) => drop(fs::create_dir_all(at.join(FOLDERS[*f as usize % FOLDERS.len()]))),
            Thing::Bundle(f, kind, inner) if depth < 4 => {
                let dir = at.join(FOLDERS[*f as usize % FOLDERS.len()]).join(["x.app", "x.appex", "x.framework", "x.xctest"][*kind as usize % 4]);
                if fs::create_dir_all(&dir).is_ok() {
                    build(inner, &dir, depth + 1);
                }
            }
            _ => {}
        }
    }
}
