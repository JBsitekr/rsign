//! Files for the fuzzer to start from.

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use std::fs;

fn main() {
    let save = |target: &str, name: String, data: &[u8]| {
        fs::create_dir_all(format!("corpus/{target}")).unwrap();
        fs::write(format!("corpus/{target}/{name}"), data).unwrap();
    };
    let small = Slice { code: 200, linkedit: 50, free: 200, ..Slice::default() };
    let shapes = [
        small.clone(),
        Slice { bits64: false, ..small.clone() },
        Slice { space: Some(100), ..small.clone() },
        Slice { space: Some(40_000), execute: false, ..small.clone() },
        Slice { info: info("a.b", "c"), behind: 9, ..small.clone() },
    ];
    for (i, s) in shapes.iter().enumerate() {
        for how in [0u8, 7, 15] {
            save("macho", format!("thin{i}-{how}"), &[&[how], &s.build()[..]].concat());
            save("macho", format!("fat{i}-{how}"), &[&[how], &fat(&[s.build(), shapes[0].build()])[..]].concat());
            save("macho", format!("one{i}-{how}"), &[&[how], &fat(&[s.build()])[..]].concat());
        }
    }
    let text = b"text ".repeat(100);
    let all = [
        Entry { mode: 0o040755, ..Entry::stored("Payload/A.app/d/", b"") },
        Entry::deflated("Payload/A.app/t", &text),
        Entry::stored("Payload/A.app/s", b"s"),
        Entry::link("Payload/A.app/l", "s"),
        Entry { mode: 0o100755, ..Entry::deflated("exe", &small.build()) },
        Entry::deflated("z", b""),
    ];
    save("ipa", "all".into(), &zip(&all));
    for (i, e) in all.iter().enumerate() {
        save("ipa", format!("{i}"), &zip(std::slice::from_ref(e)));
    }
    let t = Tmp::new();
    put(&t.0, "A.app/x", b"x");
    for level in [0, 1] {
        rsign::pack::write(&t.path("A.app"), &t.path("i"), level, None, None).unwrap();
        save("ipa", format!("own{level}"), &fs::read(t.path("i")).unwrap());
    }
    let xml = info("a.b & <c>", "이름");
    let mut binary = Vec::new();
    rsign::plists::read(&xml).unwrap().to_writer_binary(&mut binary).unwrap();
    let every = br#"<plist version="1.0"><dict><key>a</key><array><integer>-5</integer><real>1.5</real><true/><data>AAEC</data><date>2020-01-01T00:00:00Z</date></array><key>b</key><dict/></dict></plist>"#;
    for (i, p) in [&xml[..], &binary, every, b"{ a = b; c = (1, 2); }"].iter().enumerate() {
        save("plist", format!("{i}"), p);
        save("identity", format!("ent{i}"), &[&[2], *p].concat());
    }
    for id in [rsa(), ec()] {
        save("identity", format!("p12-{}", id.p12.len()), &[&[0], &id.p12[..]].concat());
        save("identity", format!("prof-{}", id.profile.len()), &[&[1], &id.profile[..]].concat());
    }
    let r = Responder::new();
    save("identity", "reply".into(), &[&[3], &r.reply(&r, 1, -10, 1000)[..]].concat());
}
