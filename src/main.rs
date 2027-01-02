//! Command line for the rsign library.

use rsign::{bundle, change::Changes, dylib, macho, ocsp, pack, plists, sign::{self, Res}, verify, zip};
use std::{
    fmt::Display,
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

const USAGE: &str = "\
Sign an app folder (or a single Mach-O file) in place, or an IPA into a new one:
  rsign -k CERT.p12 -p PASSWORD -m PROFILE.mobileprovision [-e ENTITLEMENTS.plist] [-R] App.app
  rsign -k ... -m ... -o OUT.ipa [-z LEVEL] IN.ipa
    -k  certificate and private key; or only the key (PEM or DER), if the profile has the certificate
    -e  entitlements to use instead of the profile's
    -R  leave the profile out of the app
    -z  0 stored, 1 to 9 deflated (default 1: what didn't change is copied from IN.ipa)
  The password can also come from RSIGN_PASSWORD.
  To change the app on the way:
    -b ID       bundle ID, also at the start of those of its extensions
    -n NAME     name below the icon, in every language
    -r VERSION
    -I PNG      icon
    -l DYLIB    put this into the app and load it; -w: the app starts even without it,
                -P: load it in the extensions too
    -D DYLIB    don't load this any more
    -M VERSION  oldest iOS that installs the app
    -S  show the app's documents in Files     -U  allow models that are not on the app's list
    -E  leave out the extensions              -W  leave out the watch app

  rsign verify APP                 check everything a signed app (or IPA, or single Mach-O file)
                                   states about itself
  rsign extract IPA FOLDER         unpack
  rsign ipa APP OUT.ipa LEVEL      pack an app folder
  rsign matches IPA APP            does the IPA hold exactly this app folder?
  rsign compare APP APP            two signed copies: do they differ only by the time of signing?
  rsign entitlements EXE           print the entitlements an executable is signed with
  rsign list EXE                   dylibs an executable loads
  rsign inject EXE DYLIB [weak]    load one more
  rsign remove EXE DYLIB...        load them no more (names as list prints them)
  rsign change EXE OLD NEW         load another in its place
  rsign p12check P12 PASSWORD      does this password open it?
  rsign ocsp PROFILE P12 REQUEST.der [REPLY.der]
                                   write the revocation check request, or read the reply;
                                   the password comes from RSIGN_PASSWORD";

const NO_MACHO: &str = "not a Mach-O file";
const NO_ROOM: &str = "not a Mach-O file, or there is no room for another load command";

fn read(p: &str) -> Res<Vec<u8>> {
    fs::read(p).map_err(|e| format!("{p}: {e}"))
}

/// `p` as a path, if it can be opened. What fails after that has other reasons.
fn there(p: &str) -> Res<&Path> {
    fs::File::open(p).map(|_| Path::new(p)).map_err(|e| format!("{p}: {e}"))
}

fn done(ok: bool, or: &str) -> Res<String> {
    if ok { Ok("ok".into()) } else { Err(or.into()) }
}

/// Like eprintln!, but that panics if nobody reads on.
fn say(s: impl Display) {
    let _ = writeln!(std::io::stderr(), "{s}");
}

fn password() -> String {
    std::env::var("RSIGN_PASSWORD").unwrap_or_default()
}

fn level_of(arg: &str) -> Res<u32> {
    arg.parse().ok().filter(|n| *n <= 9).ok_or_else(|| format!("{arg}: the level is a number from 0 to 9"))
}

fn run(args: &[String]) -> Res<String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let path = Path::new;
    match args[..] {
        ["-h" | "--help"] => Ok(USAGE.into()),
        ["-V" | "--version"] => Ok(concat!("rsign ", env!("CARGO_PKG_VERSION")).into()),
        ["verify", app] if is_ipa(path(app))? => {
            let (temp, app, account) = unpack(path(app))?;
            let right = verify::verify(&app).map_err(|e| format!("{e}\n{account}"))?;
            // a link in the app that was left out isn't sealed, or it would be missing
            let inside = format!("left out: {}/", app.strip_prefix(&temp.0).unwrap_or(&app).display());
            if account.contains(&inside) { Err(account) } else { Ok(right) }
        }
        ["verify", app] => verify::verify(path(app)),
        ["compare", a, b] => verify::compare(path(a), path(b)),
        ["matches", ipa, app] => verify::ipa_matches(path(ipa), path(app)),
        ["extract", ipa, to] => zip::extract(path(ipa), path(to), None),
        ["ipa", app, to, level] => {
            let level = level_of(level)?;
            delete_when_stopped(None);
            pack::write(path(app), path(to), level, None, None)?;
            Ok(if level == 0 { pack::LAST_TIMING.lock().map_or("ok".into(), |t| t.clone()) } else { "ok".into() })
        }
        ["stream", app, to] => stream(path(app), to),
        ["entitlements", exe] => verify::entitlements(there(exe)?).map(|d| String::from_utf8_lossy(&plists::write(&d.into())).into()).ok_or("no entitlements".into()),
        ["list", exe] => dylib::list(there(exe)?).map(|v| v.join("\n")).ok_or(NO_MACHO.into()),
        ["inject", exe, lib] => done(dylib::inject(there(exe)?, lib, false), NO_ROOM),
        ["inject", exe, lib, "weak"] => done(dylib::inject(there(exe)?, lib, true), NO_ROOM),
        ["remove", exe, ref libs @ ..] if !libs.is_empty() => {
            let loaded = dylib::list(there(exe)?).ok_or(NO_MACHO)?;
            if let Some(lib) = libs.iter().find(|l| !loaded.iter().any(|n| n == *l)) {
                return Err(format!("it doesn't load {lib}"));
            }
            done(dylib::remove(path(exe), &libs.iter().map(|s| s.to_string()).collect()), "it can't be changed")
        }
        ["change", exe, old, new] => done(dylib::change(there(exe)?, old, new), "it doesn't load that, or there is no room for the new name"),
        ["p12check", p12, password] => done(sign::p12_password_ok(&read(p12)?, password), "it doesn't open"),
        ["ocsp", prov, p12, request, ref reply @ ..] if reply.len() < 2 => {
            let c = ocsp::request(&read(prov)?, &read(p12)?, &password())?;
            match reply {
                [] => {
                    fs::write(request, &c.request).map_err(|e| format!("{request}: {e}"))?;
                    Ok(format!("send it to {}; the certificate expires at {:?}", c.url, c.expires))
                }
                _ => ocsp::status(&c, &read(reply[0])?).map(|s| ["good", "revoked", "unknown"].get(s as usize).unwrap_or(&"?").to_string()).map_err(|e| e.0),
            }
        }
        [first, _, ..] if first.starts_with('-') || first.ends_with(".app") || first.ends_with(".ipa") || path(first).is_file() => sign_app(&args),
        _ => Err(USAGE.into()),
    }
}

/// Writes the stream in pieces of odd sizes, as an HTTP server's ranges would be (for tests).
fn stream(app: &Path, to: &str) -> Res<String> {
    let s = pack::Stream::plan(app)?;
    let mut out = std::io::BufWriter::new(fs::File::create(to).map_err(|e| format!("{to}: {e}"))?);
    let (mut buf, mut off, mut seed) = (vec![0; 3 << 20], 0, 1u64);
    while off < s.size {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let n = 1 + (seed >> 33) as usize % (buf.len() - 1);
        let n = s.read(off, &mut buf[..n]).map_err(|e| e.to_string())?;
        out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        off += n as u64;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(format!("{} bytes, {} read for CRCs", s.size, s.crc_bytes))
}

/// A new folder that only this user can open, deleted when it is no longer needed.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Res<Temp> {
        let base = std::env::temp_dir();
        for n in 0..1000 {
            let dir = base.join(format!("rsign-{}-{n}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Temp(dir)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("{}: {e}", dir.display())),
            }
        }
        Err(format!("can't make a folder in {}", base.display()))
    }
}

/// Ctrl+C and time limits end a program at once. What it was writing would stay behind: as much as
/// a whole app, in `temp` and in an unfinished archive. To be called before there are other threads.
fn delete_when_stopped(temp: Option<PathBuf>) {
    unsafe {
        let mut stop: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut stop);
        for s in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            libc::sigaddset(&mut stop, s);
        }
        // for this thread and those it starts; the one below waits for them
        libc::pthread_sigmask(libc::SIG_BLOCK, &stop, std::ptr::null_mut());
        std::thread::spawn(move || {
            let mut signal = 0;
            libc::sigwait(&stop, &mut signal);
            let _quiet = std::io::stderr().lock(); // the others will find their files gone
            // again if they have added some in the meantime
            (0..100).any(|_| {
                let files = pack::unfinished();
                files.iter().for_each(|f| drop(fs::remove_file(f)));
                temp.iter().for_each(|d| drop(fs::remove_dir_all(d)));
                files.iter().chain(&temp).all(|p| fs::symlink_metadata(p).is_err())
            });
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &stop, std::ptr::null_mut());
            libc::raise(signal);
        });
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// If not, it is an app folder or a Mach-O file. Anything else is an error.
fn is_ipa(p: &Path) -> Res<bool> {
    let mut start = Vec::new();
    if p.is_dir() {
        return Ok(false);
    }
    fs::File::open(p).and_then(|f| f.take(20).read_to_end(&mut start)).map_err(|e| format!("{}: {e}", p.display()))?;
    let ipa = start.starts_with(b"PK");
    if ipa || macho::is_macho(&start) { Ok(ipa) } else { Err(format!("{}: not an IPA, an app or a Mach-O file", p.display())) }
}

/// Unpacks an IPA into a temporary folder. Returns that, the app in it, and an account of times.
fn unpack(ipa: &Path) -> Res<(Temp, PathBuf, String)> {
    let temp = Temp::new()?;
    delete_when_stopped(Some(temp.0.clone()));
    let account = zip::extract(ipa, &temp.0, None)?;
    let apps = fs::read_dir(temp.0.join("Payload")).map_err(|_| "no Payload folder in the IPA")?;
    let app = apps.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "app") && p.is_dir()).ok_or("no app in the IPA")?;
    Ok((temp, app, account))
}

fn sign_app(args: &[&str]) -> Res<String> {
    let (mut p12, mut pass, mut prov, mut ent, mut out, mut level, mut remove, mut input) = (None, password(), None, None, None, 1, false, None);
    let mut change = Changes::default();
    let mut args = args.iter().copied();
    while let Some(a) = args.next() {
        // the next option is no value: a forgotten one must not turn the password into something to print
        let option = |v: &str| v.strip_prefix('-').is_some_and(|o| o.len() == 1 && "kpmoezRbnrIlwPDMSUEW".contains(o));
        let mut value = || args.next().filter(|v| !option(v)).ok_or_else(|| format!("{a} needs a value"));
        match a {
            "-k" => p12 = Some(value()?),
            "-p" => pass = args.next().ok_or("-p needs a value")?.into(), // one can look like an option
            "-m" => prov = Some(value()?),
            "-e" => ent = Some(value()?),
            "-o" => out = Some(value()?),
            "-z" => level = level_of(value()?)?,
            "-R" => remove = true,
            "-b" => change.id = Some(value()?.into()),
            "-n" => change.name = Some(value()?.into()),
            "-r" => change.version = Some(value()?.into()),
            "-I" => change.icon = Some(value()?.into()),
            "-l" => change.add.push(value()?.into()),
            "-w" => change.weak = true,
            "-P" => change.in_extensions = true,
            "-D" => change.drop.push(value()?.into()),
            "-M" => change.min_os = Some(value()?.into()),
            "-S" => change.share_files = true,
            "-U" => change.any_device = true,
            "-E" => change.no_extensions = true,
            "-W" => change.no_watch = true,
            _ if a.starts_with('-') || input.is_some() => return Err(format!("{a}: unknown option (rsign --help lists them)")),
            _ => input = Some(Path::new(a)),
        }
    }
    let input = input.ok_or("what to sign is missing: an IPA, an app or a Mach-O file")?;
    let (p12, prov) = (p12.ok_or("-k CERT.p12 is missing")?, prov.ok_or("-m PROFILE.mobileprovision is missing")?);
    let ipa = is_ipa(input)?;
    if let Some(out) = out {
        (ipa || input.is_dir()).then_some(()).ok_or("a single file is signed in place, without -o")?;
        pack::check(input, Path::new(out))?;
    }
    let asset = sign::Asset::load(&read(p12)?, &pass, &read(prov)?, ent.map(read).transpose()?)?;
    let sign = |app: &Path| {
        asset.check()?; // before anything is changed
        let notes = change.apply(app)?;
        let account = bundle::sign_folder(app, &asset, remove)?;
        Ok::<_, String>(notes.iter().fold(account, |a, n| a + "; " + n))
    };
    if !ipa {
        delete_when_stopped(None);
        let account = sign(input)?;
        if let Some(out) = out {
            pack::write(input, Path::new(out), level, None, None)?;
        }
        return Ok(account);
    }
    let out = out.ok_or("an IPA needs -o OUT.ipa")?;
    let (_temp, app, unpacked) = unpack(input)?;
    let account = sign(&app)?;
    pack::write(&app, Path::new(out), level, Some(input), None)?;
    Ok(format!("{unpacked}\n{account}"))
}

fn main() -> ExitCode {
    let start = Instant::now();
    let args = std::env::args_os().skip(1).map(|a| a.into_string().map_err(|a| format!("{}: not UTF-8", a.display())));
    match args.collect::<Res<Vec<_>>>().and_then(|a| run(&a)) {
        Ok(s) => {
            // not println!, which panics if nobody reads on (rsign list X | head -1)
            let _ = writeln!(std::io::stdout(), "{s}");
            say(format_args!("{:.2} s", start.elapsed().as_secs_f64()));
            ExitCode::SUCCESS
        }
        Err(e) => {
            say(e);
            ExitCode::FAILURE
        }
    }
}
