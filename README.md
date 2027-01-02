# rsign

[한국어](README.ko.md)

Signs iOS apps on Linux and macOS, without Xcode. It is the signing engine of
[zsign](https://github.com/zhlynn/zsign), rewritten in Rust to be as fast as possible and to cope
with whatever is in an app. It is also a library, for Rust and C, and runs on iOS itself.

```
rsign -k cert.p12 -p PASSWORD -m app.mobileprovision -o signed.ipa app.ipa
```

As with any other tool, you need a signing certificate from Apple and a provisioning profile.

## Compared with zsign

**The same signatures.** Started at the same second, rsign and zsign 1.1.3 write the same app, to the
byte. [`tools/compare.sh`](tools/compare.sh) checks that; 242 IPAs of 160 different apps, up to 796 MB,
were all the same.[^1]

**Two to nine times as fast.** In seconds:

| | folder: zsign 1.1.3 | rsign | IPA to IPA: zsign 1.1.3 | rsign |
|---|---:|---:|---:|---:|
| 785 files, 185 MB, mostly code | 1.15 | **0.26** | 5.2 | **0.7** |
| 2246 files, 447 MB | 4.17 | **0.81** | 14.5 | **1.6** |
| 1558 files, 438 MB, mostly resources | 1.75 | **0.84** | 13.1 | **1.5** |

Best of 3 on a Pentium G5420: two cores, and no instructions for SHA. The IPAs are compressed (`-z 1`),
to about the same size: by zsign all over again, by rsign only where something has changed.

**Odd apps are no problem**, or you are told what is.

| In the app | zsign 1.1.3 | rsign |
|---|---|---|
| a Java `.class` file | crashes | seals it like any other file |
| an object file (`.o`) | fails | seals it like any other file |
| a framework without its executable | fails | signs the rest, and names it |
| a damaged executable or library | crashes, or signs what iOS can't load | signs the rest and names it, or refuses if the app needs it |
| an executable that the App Store has encrypted | signs it without a word | says that it won't start |
| a profile of an earlier signer in an extension | keeps it | removes it: it is for other devices, or out of date |
| `&` in an entitlement | writes `&amp;amp;`, which is not what the profile allows | right |
| an integer in an entitlement | wrong, unless it is 1 | right |
| no room for the load command of the signature | writes over the first bytes of the code | says so |
| bytes behind the old signature | a damaged signature | right |
| a link | sealed as a copy; one to a file outside of the app is replaced by a signed copy | stays a link, and is sealed as one |
| things next to `Payload` in the IPA, like the buyer's account in `iTunesMetadata.plist` | stay | only the app goes into the new IPA |

It also tells you when iOS will refuse the app because the certificate or the profile has expired, or the
profile doesn't list the certificate.

An app can come from anybody. Nothing in it makes rsign write outside of its folder. Tricks to fill the
disk or the memory are refused: an archive whose entries, still packed, add up to more than it has, or
property lists that unfold. The parsers are [fuzzed](#tests).

[^1]: With [`tools/zsign.patch`](tools/zsign.patch), which takes two differences out of zsign: in a
    fat file it writes the size of the last slice's `__TEXT` for every slice, and it signs the
    executable of a bundle twice. Old profiles in extensions are removed first.

## Install

You need Rust 1.88 or later, and OpenSSL 3 with its headers (`apt install libssl-dev pkg-config`,
`brew install openssl@3`).

```
cargo install --locked --git https://github.com/JBsitekr/rsign rsign
```

`rsign` and `rsign2` on crates.io are something else: they sign any file, but no apps.

## Use

```
rsign -k CERT.p12 -p PASSWORD -m PROFILE.mobileprovision [-e ENTITLEMENTS.plist] [-R] App.app
rsign -k ... -m ... -o OUT.ipa [-z LEVEL] IN.ipa
```

An app folder, or a single Mach-O file, is signed in place. `-k` can also be the private key alone, as
PEM or DER, if the profile has the certificate. `-e` replaces the entitlements of the profile, `-R`
leaves the profile out of the app, and `-z` is how hard to compress, from 0 (not at all) to 9. At 1, the
default, all that did not change is copied from the old IPA as it is, the code of executables too.

- Give the password in `RSIGN_PASSWORD` if there are others on the machine: they can see arguments.
- An IPA is unpacked in `$TMPDIR` or `/tmp`. There must be room for the whole app.
- What it prints is an account of times, and of what it did not sign.

### Change the app on the way

```
rsign -k ... -m ... -b com.example.second -n "Second one" -l tweak.dylib -o OUT.ipa IN.ipa
```

| | |
|---|---|
| `-b ID` | bundle ID. Those of its extensions and watch app follow |
| `-n NAME` | name below the icon, in every language |
| `-r VERSION` | version |
| `-I PNG` | icon |
| `-l DYLIB` | puts a library into the app and loads it. `-w`: the app starts even if that fails. `-P`: extensions load it too |
| `-D DYLIB` | doesn't load this library any more |
| `-M VERSION` | the oldest iOS that installs the app |
| `-S` | shows the app's documents in Files |
| `-U` | installs on models that are not on the app's list |
| `-E`, `-W` | leaves out the extensions, the watch app |

`-l` and `-D` can be repeated. The options are zsign's, and so is the result, except that

- zsign changes the name in Info.plist and in Chinese, so the old one stays in other languages.
- zsign replaces the old ID wherever it finds the text: `com.app` in `com.apple` too. Here only IDs that
  belong to the app change, and an extension that isn't named after the app, which iOS refuses, is put
  right.
- zsign damages other texts in Info.plist: `&` becomes `&amp;`, and line breaks are gone.
- background tasks named after the app keep working, and extensions that had the app's version get the
  new one too.
- kinds of extensions that the app itself defines, as it can since iOS 26, are renamed with it.

### Other commands

```
rsign verify APP                 check everything a signed app or IPA states about itself
rsign compare APP APP            two signed copies: do they differ only by the time of signing?
rsign extract IPA FOLDER         unpack
rsign ipa APP OUT.ipa LEVEL      pack
rsign matches IPA APP            does the IPA hold exactly this app?
rsign entitlements EXE           print the entitlements an executable is signed with
rsign list EXE                   print the libraries it loads
rsign inject EXE DYLIB [weak]    load one more
rsign remove EXE DYLIB...        load them no more (names as `list` prints them)
rsign change EXE OLD NEW         load another in its place
rsign p12check P12 PASSWORD      does this password open it?
rsign ocsp PROFILE P12 REQUEST.der [REPLY.der]
                                 has Apple revoked the certificate? Writes the request, reads the
                                 reply. The password comes from RSIGN_PASSWORD
```

`inject`, `remove` and `change` break the signature, so sign afterwards.

## As a library

`cargo add --git https://github.com/JBsitekr/rsign rsign`, and then

```rust
use rsign::{bundle, change::Changes, pack, sign::Asset, zip};
use std::{fs, path::Path};

fn main() -> Result<(), String> {
    let read = |p| fs::read(p).map_err(|e| e.to_string());
    let asset = Asset::load(&read("cert.p12")?, "PASSWORD", &read("app.mobileprovision")?, None)?;
    let (ipa, app) = (Path::new("app.ipa"), Path::new("work/Payload/My.app"));
    zip::extract(ipa, Path::new("work"), None)?; // a new folder: what is there already stays
    Changes { name: Some("Second one".into()), ..Changes::default() }.apply(app)?;
    bundle::sign_folder(app, &asset, false)?;
    pack::write(app, Path::new("signed.ipa"), 1, Some(ipa), None)
}
```

For C there is [`include/rsign.h`](include/rsign.h). `cargo build --release` makes `librsign.so`, or
`librsign.dylib`. A server can also hand out the IPA of a signed app without writing it to the disk:
`rsign_plan_ipa` and `rsign_read_ipa`, or `pack::Stream`.

## How it works

- The folder is listed once, and all cores take files from one queue, biggest first. Resources are
  hashed, and so is the code of executables. That is nearly all of the work, and nothing in it has to
  wait for anything else.
- Then the bundles are signed from the inside out. That takes a few hundredths of a second.
- Checksums from unpacking are kept with each file, in an extended attribute, together with its size
  and time. What did not change is not read again, for signing or for packing. (Only a file that gets
  other bytes of the same number, and then its old time back, goes unnoticed.)
- From IPA to IPA, what did not change is not compressed again, not even the code of an executable. A
  compressed file is a row of blocks. Signing changes the first bytes of an executable and those behind
  its code, so only the blocks at both ends are new. The checksums show that all in between is the same.
- On Apple systems CommonCrypto does the hashing, with the processor's own instructions. OpenSSL does it
  elsewhere, and makes the CMS signatures, as in zsign. PC processors without instructions for SHA
  (Intel's before 2021, mostly) hash four or eight pages of code at once.
- Code is never rewritten: a signature goes behind it, and the header is changed last. If signing is
  cut off, it can be started again.

The signatures are those that zsign makes by default since 2026, as Apple's own tool does: a single
CodeDirectory with SHA-256, for iOS 11 and later.

## What zsign can do and rsign can't

Signing without a certificate (ad hoc); several profiles, one for each extension; a certificate in a file
of its own (`-c`); keeping signatures from one run to the next (`.zsign_cache`); SHA-1 for iOS 10
and older; Windows; installing on a device.

## Tests

`cargo test` makes up its own certificates and apps. The [fuzz targets](fuzz/fuzz_targets) take any
bytes as an executable, an IPA, a property list, a certificate or a signed app, and sign apps of every
shape:

```
cd fuzz && cargo run --release --bin seeds && cargo +nightly fuzz run macho
```

[`tools/compare.sh`](tools/compare.sh) signs your own IPAs with zsign and with rsign.

## License

MIT, like zsign, from which much of this comes. Thanks to its author, zhlynn.
