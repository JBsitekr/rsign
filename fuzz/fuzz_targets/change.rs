//! Changes to apps whose property lists have anything in them. Files outside of the app must stay
//! as they are, a refused change must leave the app as it is, and the rest must give a good app.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "../shapes.rs"]
mod shapes;

use arbitrary::Arbitrary;
use common::{put, snapshot, Slice};
use libfuzzer_sys::fuzz_target;
use plist::Value;
use rsign::{bundle::sign_folder, change::Changes, plists, sign::Asset, verify};
use shapes::{build, Bundle};
use std::{fs, sync::OnceLock};

const KEYS: &[&str] = &["CFBundleIcons", "CFBundleIcons~ipad", "CFBundlePrimaryIcon", "CFBundleIconFiles", "CFBundleIconFile", "CFBundleIconName", "BGTaskSchedulerPermittedIdentifiers", "NSExtension", "NSExtensionAttributes", "WKAppBundleIdentifier", "WKCompanionAppBundleIdentifier", "CFBundleVersion", "CFBundleName", "CFBundleDisplayName", "CFBundleIdentifier", "CFBundleExecutable"];
const TEXTS: &[&str] = &["test.b0", "test.b0.x", "test.b00", "", "../outside", "/tmp/x", "a", "AppIcon60x60", "a.png", "Exe", ".", ".."];
const LOADS: &[&str] = &["d", "a.dylib", "@executable_path/a.dylib", "@rpath/a.dylib", "none"];

#[derive(Arbitrary, Debug)]
enum Any {
    Text(u8),
    Number(i64),
    Flag(bool),
    List(Vec<Any>),
    Map(Vec<(u8, Any)>),
}

impl Any {
    fn value(&self) -> Value {
        match self {
            Any::Text(t) => TEXTS[*t as usize % TEXTS.len()].into(),
            Any::Number(n) => (*n).into(),
            Any::Flag(b) => (*b).into(),
            Any::List(l) => Value::Array(l.iter().map(Any::value).collect()),
            Any::Map(m) => Value::Dictionary(m.iter().map(|(k, v)| (KEYS[*k as usize % KEYS.len()].to_string(), v.value())).collect()),
        }
    }
}

#[derive(Arbitrary, Debug)]
struct Input {
    app: Bundle,
    info: Vec<(u8, Any)>,
    extension: Option<Vec<(u8, Any)>>,
    language: Vec<u8>,
    text: Option<u8>,
    name: Option<String>,
    flags: [bool; 8],
    drop: Vec<u8>,
}

fuzz_target!(|input: Input| {
    static ASSET: OnceLock<Asset> = OnceLock::new();
    let asset = ASSET.get_or_init(|| common::ec().asset());
    let t = common::Tmp::new();
    let app = t.path("T.app");
    build(&input.app, &app, 0);
    let more = |bundle: &str, entries: &Vec<(u8, Any)>| {
        let mut d = plists::read(&fs::read(app.join(bundle).join("Info.plist")).unwrap()).unwrap().into_dictionary().unwrap();
        d.extend(entries.iter().map(|(k, v)| (KEYS[*k as usize % KEYS.len()].to_string(), v.value())));
        put(&app, &format!("{bundle}Info.plist"), &plists::write(&d.into()));
    };
    more("", &input.info);
    if let Some(e) = &input.extension {
        put(&app, "Extensions/E.appex/Info.plist", &common::info("test.b0.e", "E"));
        put(&app, "Extensions/E.appex/E", &Slice::default().build());
        more("Extensions/E.appex/", e);
    }
    put(&app, "x.lproj/InfoPlist.strings", &input.language);
    put(&t.0, "outside", b"x");
    put(&t.0, "in/icon.png", b"\x89PNG\r\n\x1a\n");
    put(&t.0, "in/a.dylib", &Slice::dylib().build());
    let [icon, add, weak, in_extensions, share_files, any_device, no_extensions, no_watch] = input.flags;
    let text = input.text.map(|i| TEXTS[i as usize % TEXTS.len()].to_string());
    let change = Changes {
        id: text.clone(),
        name: input.name.clone(),
        version: text,
        min_os: None,
        icon: icon.then(|| t.path("in/icon.png")),
        add: if add { vec![t.path("in/a.dylib")] } else { vec![] },
        weak,
        in_extensions,
        drop: input.drop.iter().take(3).map(|i| LOADS[*i as usize % LOADS.len()].to_string()).collect(),
        share_files,
        any_device,
        no_extensions,
        no_watch,
    };
    let before = snapshot(&t.0);
    match change.apply(&app) {
        Err(e) => assert!(snapshot(&t.0) == before, "{e}"),
        Ok(_) => {
            let outside = |all: Vec<(std::path::PathBuf, Vec<u8>)>| all.into_iter().filter(|f| !f.0.starts_with("T.app")).collect::<Vec<_>>();
            assert!(outside(snapshot(&t.0)) == outside(before));
            // only an app that no change was asked for has not been looked at yet
            match sign_folder(&app, asset, false) {
                Ok(_) => drop(verify::verify(&app).unwrap()),
                Err(e) => assert!(change == Changes::default(), "{e}"),
            }
        }
    }
});
