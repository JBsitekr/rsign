//! The C API: `rsign_*`, declared in `include/rsign.h`.
//!
//! # Safety
//! Strings are NUL-terminated or NULL; a `char *` that is returned is freed with
//! [`rsign_free_string`]. `err` points to `err_len` bytes (or is NULL) and receives a message, cut
//! to fit, NUL included. Other pointers are as the header says.
#![allow(clippy::missing_safety_doc)] // the same for all of them: above

use crate::{
    bundle, dylib, files, hash, ocsp, pack, plists,
    sign::{self, Res},
    verify, zip,
};
use std::{
    ffi::{c_void, CStr, CString},
    os::raw::c_char,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr::{null, null_mut},
    sync::OnceLock,
};

// MARK: Helpers, also for libraries built on this one

/// A C string argument; None for NULL or empty.
pub unsafe fn arg(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    Some(CStr::from_ptr(p).to_string_lossy().into_owned()).filter(|s| !s.is_empty())
}

/// Copies `msg` into a C buffer, NUL-terminated.
pub unsafe fn write_msg(err: *mut c_char, err_len: usize, msg: &str) {
    if err.is_null() || err_len == 0 {
        return;
    }
    // cut on a character boundary
    let mut n = msg.len().min(err_len - 1);
    while !msg.is_char_boundary(n) {
        n -= 1;
    }
    std::ptr::copy_nonoverlapping(msg.as_ptr(), err as *mut u8, n);
    *err.add(n) = 0;
}

/// Runs `f`; a panic becomes an error, because it must not unwind into C.
pub fn guarded<T>(f: impl FnOnce() -> Res<T>) -> Res<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| {
        let what = p.downcast_ref::<String>().map(|s| s.as_str()).or(p.downcast_ref::<&str>().copied()).unwrap_or("panic");
        Err(format!("internal error: {what}"))
    })
}

/// A string for C, freed with rsign_free_string.
pub fn give(s: String) -> *mut c_char {
    CString::new(s.replace('\0', " ")).map_or(null_mut(), CString::into_raw)
}

unsafe fn message(r: &Res<impl AsRef<str>>, err: *mut c_char, err_len: usize) -> bool {
    match r {
        Ok(s) => write_msg(err, err_len, s.as_ref()),
        Err(e) => write_msg(err, err_len, e),
    }
    r.is_ok()
}

unsafe fn report(r: Res<String>, ok: *mut bool) -> *mut c_char {
    if !ok.is_null() {
        *ok = r.is_ok();
    }
    give(r.unwrap_or_else(|e| e))
}

#[cfg(target_vendor = "apple")]
extern "C" {
    fn pthread_set_qos_class_self_np(qos: u32, relative_priority: i32) -> i32;
}

fn new_pool(threads: usize) -> Res<rayon::ThreadPool> {
    let b = rayon::ThreadPoolBuilder::new().num_threads(threads);
    // new threads start at default QoS, which iOS keeps on the slow cores
    #[cfg(target_vendor = "apple")]
    let b = b.start_handler(|_| unsafe {
        pthread_set_qos_class_self_np(0x19, 0); // QOS_CLASS_USER_INITIATED
    });
    b.build().map_err(|e| e.to_string())
}

/// Every core, shared by all entry points.
pub fn pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| new_pool(0).expect("thread pool"))
}

/// Progress callback from C: `cb(ctx, fraction)`, never called from two threads at once.
pub type ProgressFn = Option<extern "C" fn(*mut c_void, f64)>;

/// `ctx` goes as an address so it can cross threads; the caller keeps it alive for the call.
fn with_progress<R>(cb: ProgressFn, ctx: usize, f: impl FnOnce(zip::Progress) -> R) -> R {
    match cb {
        Some(cb) => f(Some(&move |p| cb(ctx as *mut c_void, p))),
        None => f(None),
    }
}

// MARK: Signing

/// Signs `app` (a .app folder) in place, like zsign with force. `err` receives the reason on
/// failure; on success an account of times, and of what was not signed or iOS will refuse.
/// `entitlements` may be NULL or empty: then the profile's are used. `threads`: 0 = every core.
#[no_mangle]
pub unsafe extern "C" fn rsign_sign(
    app: *const c_char,
    prov: *const c_char,
    p12: *const c_char,
    password: *const c_char,
    entitlements: *const c_char,
    remove_provision: bool,
    threads: u32,
    err: *mut c_char,
    err_len: usize,
) -> bool {
    let r = guarded(|| {
        let (Some(app), Some(prov), Some(p12)) = (arg(app), arg(prov), arg(p12)) else { return Err("missing app, profile or certificate path".into()) };
        if !hash::self_check() {
            return Err("hash self-test failed".into());
        }
        let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
        let ent = arg(entitlements).map(|e| read(&e)).transpose()?;
        let asset = sign::Asset::load(&read(&p12)?, &arg(password).unwrap_or_default(), &read(&prov)?, ent)?;
        let run = || bundle::sign_folder(Path::new(&app), &asset, remove_provision);
        if threads == 0 { pool().install(run) } else { new_pool(threads as usize)?.install(run) }
    });
    message(&r, err, err_len)
}

/// Checks everything a signed app states about itself against the disk. Returns a report; `*ok`
/// says whether all is right.
#[no_mangle]
pub unsafe extern "C" fn rsign_verify(app: *const c_char, ok: *mut bool) -> *mut c_char {
    let r = guarded(|| {
        let app = arg(app).ok_or("missing path")?;
        pool().install(|| verify::verify(Path::new(&app)))
    });
    report(r, ok)
}

/// Entitlements in an executable's code signature, as an XML plist. NULL if unsigned or unreadable.
#[no_mangle]
pub unsafe extern "C" fn rsign_entitlements(exe: *const c_char) -> *mut c_char {
    guarded(|| verify::entitlements(Path::new(&arg(exe).ok_or("missing path")?)).ok_or("no entitlements".into()))
        .map_or(null_mut(), |d| give(String::from_utf8_lossy(&plists::write(&d.into())).into()))
}

/// Can this p12 be opened with this password (or has none)?
#[no_mangle]
pub unsafe extern "C" fn rsign_p12_check(path: *const c_char, password: *const c_char) -> bool {
    guarded(|| {
        let path = arg(path).ok_or("missing path")?;
        Ok(std::fs::read(&path).is_ok_and(|d| sign::p12_password_ok(&d, &arg(password).unwrap_or_default())))
    }) == Ok(true)
}

// MARK: IPA

/// Unpacks an IPA into `dest` on every core. `err` receives the reason on failure, and an account
/// of times on success.
#[no_mangle]
pub unsafe extern "C" fn rsign_extract_ipa(ipa: *const c_char, dest: *const c_char, cb: ProgressFn, ctx: *mut c_void, err: *mut c_char, err_len: usize) -> bool {
    let ctx = ctx as usize;
    let r = guarded(|| {
        let (Some(ipa), Some(dest)) = (arg(ipa), arg(dest)) else { return Err("missing path".into()) };
        pool().install(|| with_progress(cb, ctx, |p| zip::extract(Path::new(&ipa), Path::new(&dest), p)))
    });
    message(&r, err, err_len)
}

/// Writes the IPA of `app` to `out`. `level` 0: stored (for installs), 1 to 9: deflated (for exports).
/// rsign_last_timing gives the reason on failure.
#[no_mangle]
pub unsafe extern "C" fn rsign_write_ipa(app: *const c_char, out: *const c_char, level: i32, cb: ProgressFn, ctx: *mut c_void) -> bool {
    let ctx = ctx as usize;
    guarded(|| {
        let (Some(app), Some(out)) = (arg(app), arg(out)) else { return Err("missing path".into()) };
        pool().install(|| with_progress(cb, ctx, |p| pack::write(Path::new(&app), Path::new(&out), level.max(0) as u32, None, p)))
    })
    .map_err(pack::note)
    .is_ok()
}

/// Plans the stored IPA of `app` without writing it. NULL on failure (rsign_last_timing gives the
/// reason). `crc_bytes`: bytes read now to work out CRCs; the others were known. Free with rsign_free_ipa.
#[no_mangle]
pub unsafe extern "C" fn rsign_plan_ipa(app: *const c_char, size: *mut u64, crc_bytes: *mut u64) -> *mut c_void {
    let plan = guarded(|| {
        let app = arg(app).ok_or("missing path")?;
        pool().install(|| pack::Stream::plan(Path::new(&app)))
    });
    let Ok(s) = plan.map_err(pack::note) else { return null_mut() };
    for (to, v) in [(size, s.size), (crc_bytes, s.crc_bytes)] {
        if !to.is_null() {
            *to = v;
        }
    }
    Box::into_raw(Box::new(s)) as *mut c_void
}

/// Copies up to `len` bytes at `offset` into `buf`. Returns bytes copied (0 at the end), -1 on
/// error. Safe from several threads at once.
#[no_mangle]
pub unsafe extern "C" fn rsign_read_ipa(plan: *const c_void, offset: u64, buf: *mut u8, len: u64) -> i64 {
    if plan.is_null() || (buf.is_null() && len > 0) {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    let (plan, buf) = (&*(plan as *const pack::Stream), std::slice::from_raw_parts_mut(buf, len as usize));
    guarded(|| plan.read(offset, buf).map_err(|e| e.to_string())).map_or(-1, |n| n as i64)
}

#[no_mangle]
pub unsafe extern "C" fn rsign_free_ipa(plan: *mut c_void) {
    if !plan.is_null() {
        drop(Box::from_raw(plan as *mut pack::Stream));
    }
}

/// Times of the last rsign_plan_ipa or stored rsign_write_ipa, or why it failed.
#[no_mangle]
pub unsafe extern "C" fn rsign_last_timing() -> *mut c_char {
    give(pack::LAST_TIMING.lock().map(|s| s.clone()).unwrap_or_default())
}

/// Does the IPA hold exactly this app folder, byte for byte? Returns a report.
#[no_mangle]
pub unsafe extern "C" fn rsign_ipa_matches(ipa: *const c_char, app: *const c_char, ok: *mut bool) -> *mut c_char {
    let r = guarded(|| {
        let (Some(ipa), Some(app)) = (arg(ipa), arg(app)) else { return Err("missing path".into()) };
        pool().install(|| verify::ipa_matches(Path::new(&ipa), Path::new(&app)))
    });
    report(r, ok)
}

// MARK: Dylibs

/// Dylib load commands of `exe`, one per line (every slice, in order). NULL if it isn't a Mach-O file.
#[no_mangle]
pub unsafe extern "C" fn rsign_list_dylibs(exe: *const c_char) -> *mut c_char {
    guarded(|| dylib::list(Path::new(&arg(exe).ok_or("missing path")?)).ok_or("not a Mach-O file".into())).map_or(null_mut(), |v| give(v.join("\n")))
}

/// Adds LC_LOAD_(WEAK_)DYLIB `dylib` to every slice of `exe` (or switches its kind).
#[no_mangle]
pub unsafe extern "C" fn rsign_inject_dylib(exe: *const c_char, dylib: *const c_char, weak: bool) -> bool {
    guarded(|| Ok(arg(exe).zip(arg(dylib)).is_some_and(|(e, d)| dylib::inject(Path::new(&e), &d, weak)))) == Ok(true)
}

/// Removes the dylib load commands named in `names[0..count]`.
#[no_mangle]
pub unsafe extern "C" fn rsign_remove_dylibs(exe: *const c_char, names: *const *const c_char, count: usize) -> bool {
    if names.is_null() && count > 0 {
        return false;
    }
    guarded(|| {
        let names = (0..count).filter_map(|i| arg(*names.add(i))).collect();
        Ok(arg(exe).is_some_and(|e| dylib::remove(Path::new(&e), &names)))
    }) == Ok(true)
}

/// Renames dylib `old` to `new` in place. False if a slice doesn't have it or has no room.
#[no_mangle]
pub unsafe extern "C" fn rsign_change_dylib_path(exe: *const c_char, old: *const c_char, new: *const c_char) -> bool {
    guarded(|| {
        let (Some(e), Some(o), Some(n)) = (arg(exe), arg(old), arg(new)) else { return Ok(false) };
        Ok(dylib::change(Path::new(&e), &o, &n))
    }) == Ok(true)
}

// MARK: Files and strings

/// Every entry below `dir` (folders too, links not followed), relative, one per line. NULL if
/// `dir` can't be read, or a name holds a newline or is not UTF-8.
#[no_mangle]
pub unsafe extern "C" fn rsign_list_files(dir: *const c_char) -> *mut c_char {
    guarded(|| {
        let dir = arg(dir).ok_or("missing path")?;
        let items = pool().install(|| files::tree(Path::new(&dir), files::Stat::None))?;
        let names = items.iter().map(|i| std::str::from_utf8(&i.rel).ok().filter(|r| !r.contains('\n'))).collect::<Option<Vec<_>>>();
        Ok(names.ok_or("a name can't be listed")?.join("\n"))
    })
    .map_or(null_mut(), give)
}

#[no_mangle]
pub unsafe extern "C" fn rsign_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

// MARK: Certificate check

type Ocsp = (ocsp::Check, CString);

/// Builds the OCSP request for the certificate in `p12`. Returns a handle (NULL on failure,
/// reason in `err`); `url`/`request`/`request_len` stay valid until rsign_ocsp_free.
/// `expires`: certificate expiry in seconds since 1970, or INT64_MIN if unreadable.
#[no_mangle]
pub unsafe extern "C" fn rsign_ocsp_request(
    prov: *const c_char,
    p12: *const c_char,
    password: *const c_char,
    url: *mut *const c_char,
    request: *mut *const u8,
    request_len: *mut usize,
    expires: *mut i64,
    err: *mut c_char,
    err_len: usize,
) -> *mut c_void {
    let r: Res<Box<Ocsp>> = guarded(|| {
        let (Some(prov), Some(p12)) = (arg(prov), arg(p12)) else { return Err("missing certificate or profile path".into()) };
        let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
        let c = ocsp::request(&read(&prov)?, &read(&p12)?, &arg(password).unwrap_or_default())?;
        let url = CString::new(c.url.clone()).map_err(|e| e.to_string())?;
        Ok(Box::new((c, url)))
    });
    match r {
        Ok(h) => {
            *url = h.1.as_ptr();
            *request = h.0.request.as_ptr();
            *request_len = h.0.request.len();
            *expires = h.0.expires.unwrap_or(i64::MIN);
            Box::into_raw(h) as *mut c_void
        }
        Err(e) => {
            (*url, *request, *request_len, *expires) = (null(), null(), 0, i64::MIN);
            write_msg(err, err_len, &e);
            null_mut()
        }
    }
}

/// Reads the responder's reply: 0 good, 1 revoked, 2 unknown; -1 error, -2 error where the
/// expiry is still worth showing (reason in `err`).
#[no_mangle]
pub unsafe extern "C" fn rsign_ocsp_status(handle: *const c_void, reply: *const u8, len: usize, err: *mut c_char, err_len: usize) -> i32 {
    if handle.is_null() || reply.is_null() {
        write_msg(err, err_len, "no reply");
        return -1;
    }
    let (check, reply) = (&(*(handle as *const Ocsp)).0, std::slice::from_raw_parts(reply, len));
    match guarded(|| Ok(ocsp::status(check, reply))).unwrap_or_else(|e| Err((e, false))) {
        Ok(s) => s,
        Err((e, show_date)) => {
            write_msg(err, err_len, &e);
            if show_date { -2 } else { -1 }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn rsign_ocsp_free(handle: *mut c_void) {
    if !handle.is_null() {
        drop(Box::from_raw(handle as *mut Ocsp));
    }
}
