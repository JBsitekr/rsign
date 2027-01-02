//! The C functions, called as from C.

mod common;

use common::*;
use rsign::capi::*;
use std::{
    collections::BTreeSet,
    ffi::{c_void, CStr, CString},
    fs,
    os::raw::c_char,
    path::Path,
    ptr::{null, null_mut},
};

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn path(p: &Path) -> CString {
    c(p.to_str().unwrap())
}

fn take(s: *mut c_char) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let r = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
    unsafe { rsign_free_string(s) };
    Some(r)
}

/// Checksums are kept in extended attributes, which not every file system has.
fn has_attributes(file: &CStr) -> bool {
    let name = c"user.test";
    #[cfg(target_vendor = "apple")]
    let r = unsafe { libc::setxattr(file.as_ptr(), name.as_ptr(), name.as_ptr().cast(), 1, 0, 0) };
    #[cfg(not(target_vendor = "apple"))]
    let r = unsafe { libc::setxattr(file.as_ptr(), name.as_ptr(), name.as_ptr().cast(), 1, 0) };
    r == 0
}

extern "C" fn progress(ctx: *mut c_void, part: f64) {
    unsafe { (*(ctx as *mut Vec<f64>)).push(part) };
}

/// Every function does what it says, from a signed app to an IPA and back.
#[test]
fn the_whole_way() {
    let t = Tmp::new();
    let app = t.path("T.app");
    sample_app(&app);
    fs::write(t.path("c.p12"), &rsa().p12).unwrap();
    fs::write(t.path("p"), &rsa().profile).unwrap();
    let (a, p12, prov, pass) = (path(&app), path(&t.path("c.p12")), path(&t.path("p")), c(PASSWORD));
    let mut err = [1 as c_char; 300];
    let message = |err: &[c_char]| unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap().to_string();
    unsafe {
        assert!(rsign_p12_check(p12.as_ptr(), pass.as_ptr()) && !rsign_p12_check(p12.as_ptr(), c("no").as_ptr()) && !rsign_p12_check(p12.as_ptr(), null()));
        // one without a password opens with none, and with any
        let id = rsa().asset();
        fs::write(t.path("open.p12"), openssl::pkcs12::Pkcs12::builder().pkey(&id.key).cert(&id.cert).build2("").unwrap().to_der().unwrap()).unwrap();
        let open = path(&t.path("open.p12"));
        for typed in [c("").as_ptr(), c("no").as_ptr(), null()] {
            assert!(rsign_p12_check(open.as_ptr(), typed));
        }
        let exe = path(&app.join("App"));
        assert!(rsign_inject_dylib(exe.as_ptr(), c("@rpath/a.dylib").as_ptr(), true));
        assert!(rsign_change_dylib_path(exe.as_ptr(), c("@rpath/a.dylib").as_ptr(), c("@rpath/b").as_ptr()));
        assert!(take(rsign_list_dylibs(exe.as_ptr())).unwrap().ends_with("\n@rpath/b"));
        let b = c("@rpath/b");
        assert!(rsign_remove_dylibs(exe.as_ptr(), [b.as_ptr()].as_ptr(), 1));
        assert!(!take(rsign_list_dylibs(exe.as_ptr())).unwrap().contains('\n'));

        assert!(!rsign_sign(a.as_ptr(), prov.as_ptr(), p12.as_ptr(), c("no").as_ptr(), null(), false, 0, err.as_mut_ptr(), err.len()));
        assert!(message(&err).contains("p12"));
        for threads in [0, 1] {
            assert!(rsign_sign(a.as_ptr(), prov.as_ptr(), p12.as_ptr(), pass.as_ptr(), null(), false, threads, err.as_mut_ptr(), err.len()), "{}", message(&err));
            assert!(message(&err).contains("total"));
        }
        let mut ok = false;
        let report = take(rsign_verify(a.as_ptr(), &mut ok)).unwrap();
        assert!(ok, "{report}");
        assert!(take(rsign_entitlements(exe.as_ptr())).unwrap().contains("keychain-access-groups"));

        let mut seen: Vec<f64> = Vec::new();
        let ctx = &raw mut seen as *mut c_void;
        let (ipa, out) = (path(&t.path("a.ipa")), path(&t.path("out")));
        assert!(rsign_write_ipa(a.as_ptr(), ipa.as_ptr(), 1, Some(progress), ctx));
        assert!(rsign_extract_ipa(ipa.as_ptr(), out.as_ptr(), Some(progress), ctx, err.as_mut_ptr(), err.len()));
        assert_eq!(seen.iter().filter(|p| **p == 1.0).count(), 2);
        take(rsign_ipa_matches(ipa.as_ptr(), a.as_ptr(), &mut ok)).unwrap();
        assert!(ok);

        let (mut size, mut read) = (0, 9);
        let plan = rsign_plan_ipa(a.as_ptr(), &mut size, &mut read);
        // only what signing wrote last: lists and the profile
        assert!((read < 50_000 || !has_attributes(&prov)) && size > 600_000, "{read} {size} {:?}", take(rsign_last_timing()));
        assert!(rsign_write_ipa(a.as_ptr(), ipa.as_ptr(), 0, None, null_mut()));
        let mut buf = vec![0; size as usize + 10];
        assert_eq!(rsign_read_ipa(plan, 0, buf.as_mut_ptr(), buf.len() as u64), size as i64);
        assert!(buf[..size as usize] == fs::read(t.path("a.ipa")).unwrap());
        assert_eq!(rsign_read_ipa(plan, size, buf.as_mut_ptr(), 10), 0);
        rsign_free_ipa(plan);

        let names: BTreeSet<String> = take(rsign_list_files(a.as_ptr())).unwrap().lines().map(String::from).collect();
        assert_eq!(names, snapshot(&app).into_iter().map(|e| e.0.to_str().unwrap().to_string()).collect());
        fs::write(app.join("two\nlines"), b"").unwrap();
        assert!(rsign_list_files(a.as_ptr()).is_null());

        let (mut url, mut request, mut len, mut expires) = (null(), null(), 0, 0);
        macro_rules! ask {
            ($pass:expr) => {
                rsign_ocsp_request(prov.as_ptr(), p12.as_ptr(), $pass.as_ptr(), &mut url, &mut request, &mut len, &mut expires, err.as_mut_ptr(), err.len())
            };
        }
        let check = ask!(pass);
        assert!(!check.is_null() && CStr::from_ptr(url).to_str() == Ok(OCSP) && *request == 0x30 && len > 50 && expires > 1_700_000_000);
        assert_eq!(rsign_ocsp_status(check, b"no".as_ptr(), 2, err.as_mut_ptr(), err.len()), -1);
        assert!(message(&err).contains("can't be read"));
        rsign_ocsp_free(check);
        assert!(ask!(c("no")).is_null());
        assert!(message(&err).contains("password") && url.is_null() && len == 0 && expires == i64::MIN);
    }
}

/// NULL everywhere: an error, not a crash.
#[test]
fn nothing_given() {
    unsafe {
        let (mut ok, mut err) = (true, [1 as c_char; 4]);
        assert!(!rsign_sign(null(), null(), null(), null(), null(), false, 0, err.as_mut_ptr(), err.len()));
        assert_eq!(err, [b'm' as c_char, b'i' as c_char, b's' as c_char, 0]);
        assert!(!rsign_sign(null(), null(), null(), null(), null(), false, 0, null_mut(), 0));
        assert!(!rsign_extract_ipa(null(), null(), None, null_mut(), null_mut(), 0));
        assert!(!rsign_write_ipa(null(), null(), -5, None, null_mut()));
        for failed in [rsign_write_ipa(null(), null(), 1, None, null_mut()), !rsign_plan_ipa(null(), null_mut(), null_mut()).is_null()] {
            assert!(!failed && take(rsign_last_timing()).unwrap() == "missing path");
        }
        assert_eq!(rsign_read_ipa(null(), 0, null_mut(), 0), -1);
        assert!(!rsign_p12_check(null(), null()) && !rsign_inject_dylib(null(), null(), true) && !rsign_change_dylib_path(null(), null(), null()));
        assert!(!rsign_remove_dylibs(null(), null(), 3) && !rsign_remove_dylibs(null(), null(), 0));
        for r in [rsign_list_dylibs(null()), rsign_list_files(null()), rsign_entitlements(null())] {
            assert!(r.is_null());
        }
        take(rsign_verify(null(), &mut ok));
        assert!(!ok);
        take(rsign_ipa_matches(null(), null(), null_mut()));
        assert_eq!(rsign_ocsp_status(null(), null(), 0, null_mut(), 0), -1);
        rsign_free_string(null_mut());
        rsign_free_ipa(null_mut());
        rsign_ocsp_free(null_mut());
    }
}

/// The header declares what the library exports.
#[test]
fn header_is_complete() {
    let names = |s: &str, before: &str| -> BTreeSet<String> {
        s.lines().filter(|l| l.contains(before) && !l.starts_with("//")).filter_map(|l| Some(l[l.find("rsign_")?..].split('(').next()?.to_string())).collect()
    };
    let header = names(&include_str!("../include/rsign.h").replace("typedef", "//"), "rsign_");
    assert_eq!(names(include_str!("../src/capi.rs"), "extern \"C\" fn rsign_"), header.into_iter().filter(|n| n != "rsign_progress_fn").collect());
}
